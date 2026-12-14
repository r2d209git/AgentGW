"""Phase 4: plugin API — entry-point loading, version check, lifecycle, extra listeners."""

from __future__ import annotations

import socket
from dataclasses import dataclass, field
from typing import Any

import httpx
import pytest
from pydantic import BaseModel, ConfigDict

from aci_gateway.config import GatewayConfig
from aci_gateway.plugin import (
    PLUGIN_API_VERSION,
    PluginContext,
    PluginError,
    PluginHost,
    TLSConfig,
    is_loopback,
    load_plugins,
    parse_bind,
)

from conftest import Keys, base_config


class EchoConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")
    bind: str | None = None
    fail: bool = False


@dataclass
class EchoPlugin:
    name: str = "echo"
    requires_api: int = PLUGIN_API_VERSION
    events: list[str] = field(default_factory=list)
    ctx: PluginContext | None = None

    def config_model(self) -> type[BaseModel]:
        return EchoConfig

    async def start(self, ctx: PluginContext, cfg: BaseModel) -> None:
        assert isinstance(cfg, EchoConfig)
        if cfg.fail:
            raise RuntimeError("boom")
        self.ctx = ctx
        self.events.append("start")
        if cfg.bind:
            ctx.add_listener(_echo_app, cfg.bind)

    async def stop(self) -> None:
        self.events.append("stop")
        raise RuntimeError("stop failures are logged, not raised")


async def _echo_app(scope: dict[str, Any], receive: Any, send: Any) -> None:
    assert scope["type"] == "http"
    await send({"type": "http.response.start", "status": 200,
                "headers": [(b"content-type", b"text/plain")]})
    await send({"type": "http.response.body", "body": b"echo"})


@dataclass
class FakeEntryPoint:
    obj: Any

    def load(self) -> Any:
        if isinstance(self.obj, Exception):
            raise self.obj
        return self.obj


def _cfg(tmp_path: Any, keys: Keys, plugins: dict[str, Any] | None = None,
         **dev: bool) -> GatewayConfig:
    raw = base_config(tmp_path, keys)
    if plugins is not None:
        raw["plugins"] = plugins
    raw["dev"] = dev
    return GatewayConfig.model_validate(raw)


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def test_no_plugins_never_touches_entry_points(tmp_path: Any, keys: Keys) -> None:
    def explode() -> dict[str, Any]:
        raise AssertionError("entry points must not be read without plugins:")

    host = load_plugins(_cfg(tmp_path, keys), available=explode)
    assert host.plugins == []


def test_named_but_missing_plugin_fails_with_install_hint(tmp_path: Any, keys: Keys) -> None:
    with pytest.raises(PluginError, match=r"not installed.*pip install aci-admin"):
        load_plugins(_cfg(tmp_path, keys, {"admin": {}}), available=dict)


def test_installed_but_unnamed_plugin_is_ignored(tmp_path: Any, keys: Keys) -> None:
    plugin = EchoPlugin()
    host = load_plugins(_cfg(tmp_path, keys, {"echo": None}),
                        available=lambda: {"echo": FakeEntryPoint(plugin),
                                           "other": FakeEntryPoint(RuntimeError("never"))})
    assert host.plugins == [plugin]


@pytest.mark.parametrize(("obj", "block", "message"), [
    (RuntimeError("import boom"), {}, "failed to import"),
    (object(), {}, "does not implement"),
    (EchoPlugin(requires_api=PLUGIN_API_VERSION + 1), {}, "requires plugin API"),
    (EchoPlugin(name="other"), {}, "provides plugin 'other'"),
    (EchoPlugin(), {"unknown": 1}, "plugins.echo"),
])
def test_plugin_rejected(tmp_path: Any, keys: Keys, obj: Any, block: dict[str, Any],
                         message: str) -> None:
    with pytest.raises(PluginError, match=message):
        load_plugins(_cfg(tmp_path, keys, {"echo": block}),
                     available=lambda: {"echo": FakeEntryPoint(obj)})


@pytest.mark.parametrize("bad", [{"Not-An-Id": {}}, {"echo": [1]}])
def test_plugins_block_validation(tmp_path: Any, keys: Keys, bad: dict[str, Any]) -> None:
    with pytest.raises(ValueError, match="plugins"):
        _cfg(tmp_path, keys, bad)


def test_bind_parsing() -> None:
    assert parse_bind("127.0.0.1:9101") == ("127.0.0.1", 9101)
    assert parse_bind("[::1]:9101") == ("::1", 9101)
    for bad in ("9101", ":80", "host:0", "host:x", "host:70000"):
        with pytest.raises(PluginError):
            parse_bind(bad)
    assert is_loopback("localhost") and is_loopback("::1") and not is_loopback("0.0.0.0")
    assert not is_loopback("example.com")


def _ctx_factory(host: PluginHost) -> PluginContext:
    return PluginContext(config_manager=None, metrics=None, events=None,  # type: ignore[arg-type]
                         queries=None, build_info={"plugin_api": 1}, _host=host)


async def test_listener_serves_on_same_loop_and_stops(tmp_path: Any, keys: Keys) -> None:
    port = _free_port()
    plugin = EchoPlugin()
    cfg = _cfg(tmp_path, keys, {"echo": {"bind": f"127.0.0.1:{port}"}})
    host = load_plugins(cfg, available=lambda: {"echo": FakeEntryPoint(plugin)})
    await host.start(_ctx_factory)
    try:
        async with httpx.AsyncClient() as client:
            resp = await client.get(f"http://127.0.0.1:{port}/")
        assert resp.text == "echo" and "server" not in resp.headers
    finally:
        await host.stop()
    assert plugin.events == ["start", "stop"]
    with pytest.raises(httpx.ConnectError):
        async with httpx.AsyncClient() as client:
            await client.get(f"http://127.0.0.1:{port}/")


async def test_listener_bind_failure_is_a_startup_error(tmp_path: Any, keys: Keys) -> None:
    with socket.socket() as busy:
        busy.bind(("127.0.0.1", 0))
        busy.listen()
        port = busy.getsockname()[1]
        cfg = _cfg(tmp_path, keys, {"echo": {"bind": f"127.0.0.1:{port}"}})
        host = load_plugins(cfg, available=lambda: {"echo": FakeEntryPoint(EchoPlugin())})
        with pytest.raises(PluginError, match="failed to start"):
            await host.start(_ctx_factory)
        await host.stop()


async def test_non_loopback_bind_requires_tls(tmp_path: Any, keys: Keys) -> None:
    cfg = _cfg(tmp_path, keys, {"echo": {"bind": "0.0.0.0:9555"}})
    host = load_plugins(cfg, available=lambda: {"echo": FakeEntryPoint(EchoPlugin())})
    with pytest.raises(PluginError, match="requires tls"):
        await host.start(_ctx_factory)
    await host.stop()


async def test_tls_paths_resolved_and_insecure_opt_in(tmp_path: Any, keys: Keys) -> None:
    cfg = _cfg(tmp_path, keys, {}, allow_insecure_admin=True)
    host = PluginHost(cfg, [])
    host.add_listener(_echo_app, "0.0.0.0:1", None)  # allowed by the dev flag (never started)
    host.add_listener(_echo_app, "10.0.0.1:1", TLSConfig(cert="c.pem", key="k.pem"))
    servers = [lis.server.config for lis in host._listeners]
    assert servers[1].ssl_certfile == str(tmp_path / "c.pem")
    await host.stop()


async def test_plugin_start_failure_is_wrapped(tmp_path: Any, keys: Keys) -> None:
    cfg = _cfg(tmp_path, keys, {"echo": {"fail": True}})
    host = load_plugins(cfg, available=lambda: {"echo": FakeEntryPoint(EchoPlugin())})
    with pytest.raises(PluginError, match="failed to start: boom"):
        await host.start(_ctx_factory)
