"""Versioned plugin API (phase 4).

Core runs with no plugin at all. Plugins are separate distributions advertised through the
`aci_gateway.plugins` entry-point group and are loaded ONLY when named under `plugins:` in
gateway.yaml. A plugin sees the gateway through `PluginContext`, a read-mostly facade without
access to keys or secrets; configuration changes go through `ConfigManager`, which enforces the
core validation rules.
"""

from __future__ import annotations

import asyncio
import contextlib
import ipaddress
import logging
from collections.abc import Callable, Generator, Iterable
from dataclasses import dataclass, field
from importlib import metadata
from typing import TYPE_CHECKING, Any, Protocol, runtime_checkable

import uvicorn
from pydantic import BaseModel, ConfigDict, ValidationError

if TYPE_CHECKING:
    from aci_gateway.config import GatewayConfig
    from aci_gateway.config_manager import ConfigManager

PLUGIN_API_VERSION = 1
ENTRY_POINT_GROUP = "aci_gateway.plugins"
LISTENER_START_TIMEOUT_S = 10.0
LISTENER_STOP_TIMEOUT_S = 10.0
log = logging.getLogger("aci_gateway.plugin")

ASGIApp = Callable[..., Any]


class PluginError(RuntimeError):
    """A plugin cannot be loaded, configured or started (startup error)."""


class TLSConfig(BaseModel):
    """PEM certificate / key paths for an extra listener (relative to the config directory)."""

    model_config = ConfigDict(frozen=True, extra="forbid")
    cert: str
    key: str


@runtime_checkable
class Plugin(Protocol):
    name: str
    requires_api: int

    def config_model(self) -> type[BaseModel]:
        """Model that validates the plugin's own `plugins.<name>` block."""

    async def start(self, ctx: PluginContext, cfg: BaseModel) -> None: ...

    async def stop(self) -> None: ...


def parse_bind(bind: str) -> tuple[str, int]:
    """'127.0.0.1:9101' / '[::1]:9101' -> (host, port)."""
    host, sep, port = bind.rpartition(":")
    if not sep or not host or not port.isdigit() or not 0 < int(port) < 65536:
        raise PluginError(f"invalid bind {bind!r}; expected host:port")
    return host.strip("[]"), int(port)


def is_loopback(host: str) -> bool:
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


class _QuietServer(uvicorn.Server):
    """uvicorn Server that leaves process signal handling to the main server."""

    @contextlib.contextmanager
    def capture_signals(self) -> Generator[None, None, None]:
        yield


@dataclass
class _Listener:
    bind: str
    server: uvicorn.Server
    task: asyncio.Task[None] | None = None


@dataclass
class PluginContext:
    """What a plugin may use. No private keys, no secrets, no raw StateStore."""

    config_manager: ConfigManager
    metrics: Any  # aci_gateway.observability metrics registry (None if not wired)
    events: Any  # aci_gateway.observability EventLog
    queries: Any  # aci_gateway.observability ObservabilityQueries
    build_info: dict[str, Any]
    _host: PluginHost = field(repr=False)

    def config(self) -> GatewayConfig:
        """Current immutable config snapshot (changes after a hot reload)."""
        return self.config_manager.current().config

    def redacted_config(self) -> dict[str, Any]:
        return self.config_manager.redacted_config()

    def add_listener(self, app: ASGIApp, bind: str, tls: TLSConfig | None = None) -> None:
        """Serve `app` on an extra uvicorn Server in this process and event loop."""
        self._host.add_listener(app, bind, tls)


class PluginHost:
    """Holds the configured plugins; starts/stops them and their extra listeners."""

    def __init__(self, config: GatewayConfig, plugins: Iterable[tuple[Plugin, BaseModel]]) -> None:
        self._config = config
        self._plugins = list(plugins)
        self._listeners: list[_Listener] = []
        self._started: list[Plugin] = []

    @property
    def plugins(self) -> list[Plugin]:
        return [p for p, _cfg in self._plugins]

    def add_listener(self, app: ASGIApp, bind: str, tls: TLSConfig | None) -> None:
        host, port = parse_bind(bind)
        if tls is None and not is_loopback(host) and not self._config.dev.allow_insecure_admin:
            raise PluginError(f"listener {bind}: a non-loopback bind requires tls "
                              "(or dev.allow_insecure_admin: true)")
        cert = str(self._config.resolve_path(tls.cert)) if tls else None
        key = str(self._config.resolve_path(tls.key)) if tls else None
        ucfg = uvicorn.Config(app, host=host, port=port, ssl_certfile=cert, ssl_keyfile=key,
                              log_config=None, proxy_headers=False, server_header=False,
                              lifespan="off")
        listener = _Listener(bind, _QuietServer(ucfg))
        listener.task = asyncio.get_running_loop().create_task(_serve(listener))
        self._listeners.append(listener)

    async def start(self, ctx_factory: Callable[[PluginHost], PluginContext]) -> None:
        for plugin, cfg in self._plugins:
            try:
                await plugin.start(ctx_factory(self), cfg)
            except PluginError:
                raise
            except Exception as exc:
                raise PluginError(f"plugin {plugin.name!r} failed to start: {exc}") from exc
            self._started.append(plugin)
            log.info("plugin %s started", plugin.name)
        await self._wait_listeners()

    async def _wait_listeners(self) -> None:
        loop = asyncio.get_running_loop()
        deadline = loop.time() + LISTENER_START_TIMEOUT_S
        for listener in self._listeners:
            while not listener.server.started:
                if listener.task is None or listener.task.done() or loop.time() > deadline:
                    raise PluginError(f"listener {listener.bind} failed to start")
                await asyncio.sleep(0.02)
            log.info("plugin listener on %s", listener.bind)

    async def stop(self) -> None:
        for plugin in reversed(self._started):
            try:
                await plugin.stop()
            except Exception:  # noqa: BLE001 - one failing plugin must not block shutdown
                log.exception("plugin %s failed to stop", plugin.name)
        self._started.clear()
        for listener in self._listeners:
            listener.server.should_exit = True
        tasks = [lis.task for lis in self._listeners if lis.task is not None]
        if tasks:
            _done, pending = await asyncio.wait(tasks, timeout=LISTENER_STOP_TIMEOUT_S)
            for task in pending:
                task.cancel()
        self._listeners.clear()


async def _serve(listener: _Listener) -> None:
    try:
        await listener.server.serve()
    except (Exception, SystemExit):  # uvicorn exits(1) when the port cannot be bound
        log.exception("listener %s stopped with an error", listener.bind)


def _entry_points() -> dict[str, Any]:
    return {ep.name: ep for ep in metadata.entry_points(group=ENTRY_POINT_GROUP)}


def load_plugins(
    config: GatewayConfig,
    *,
    available: Callable[[], dict[str, Any]] | None = None,
) -> PluginHost:
    """Resolve every plugin named under `plugins:`; installed but unnamed plugins are ignored.

    `available` maps entry-point name -> object with `.load()` (tests inject fakes).
    """
    found = (available or _entry_points)() if config.plugins else {}
    loaded = [_load_one(name, block, found) for name, block in config.plugins.items()]
    return PluginHost(config, loaded)


def _load_one(name: str, block: dict[str, Any], found: dict[str, Any]) -> tuple[Plugin, BaseModel]:
    ep = found.get(name)
    if ep is None:
        raise PluginError(f"plugin {name!r} is named in config 'plugins:' but is not installed "
                          f"(install it, e.g. `pip install aci-{name}`)")
    try:
        plugin = ep.load()
    except Exception as exc:
        raise PluginError(f"plugin {name!r} failed to import: {exc}") from exc
    if not isinstance(plugin, Plugin):
        raise PluginError(f"plugin {name!r} does not implement the ACI plugin API")
    if plugin.requires_api != PLUGIN_API_VERSION:
        raise PluginError(f"plugin {name!r} requires plugin API {plugin.requires_api}; "
                          f"this gateway provides {PLUGIN_API_VERSION}")
    if plugin.name != name:
        raise PluginError(f"entry point {name!r} provides plugin {plugin.name!r}")
    try:
        cfg = plugin.config_model().model_validate(block or {})
    except ValidationError as exc:
        raise PluginError(f"plugins.{name}: {exc}") from exc
    return plugin, cfg
