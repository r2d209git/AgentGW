"""Optional core-only Prometheus listener (`observability.metrics_bind`): serves GET /metrics only.

Runs as an extra uvicorn Server on the gateway's event loop; it never installs signal handlers
(the main server owns them) and never serves anything but the metrics text.
"""

from __future__ import annotations

import asyncio
import contextlib
import logging
import socket
from collections.abc import Awaitable, Callable, Iterator
from typing import Any

import uvicorn

from aci_gateway.observability.config import is_loopback, parse_bind
from aci_gateway.observability.metrics import CONTENT_TYPE, MetricsRegistry

STARTUP_TIMEOUT_S = 5.0
SHUTDOWN_TIMEOUT_S = 5.0
log = logging.getLogger("aci_gateway.observability.listener")

Scope = dict[str, Any]
Receive = Callable[[], Awaitable[dict[str, Any]]]
Send = Callable[[dict[str, Any]], Awaitable[None]]


def metrics_app(registry: MetricsRegistry) -> Callable[[Scope, Receive, Send], Awaitable[None]]:
    async def app(scope: Scope, _receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            return
        if scope["path"] != "/metrics":
            await _respond(send, 404, b"not found\n", "text/plain; charset=utf-8")
        elif scope["method"] not in ("GET", "HEAD"):
            await _respond(send, 405, b"method not allowed\n", "text/plain; charset=utf-8")
        else:
            await _respond(send, 200, registry.render().encode("utf-8"), CONTENT_TYPE)
    return app


async def _respond(send: Send, status: int, body: bytes, content_type: str) -> None:
    headers = [(b"content-type", content_type.encode()), (b"cache-control", b"no-store"),
               (b"x-content-type-options", b"nosniff")]
    await send({"type": "http.response.start", "status": status, "headers": headers})
    await send({"type": "http.response.body", "body": body})


def _bind_socket(host: str, port: int) -> socket.socket:
    family = socket.AF_INET6 if ":" in host else socket.AF_INET
    sock = socket.socket(family, socket.SOCK_STREAM)
    try:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind((host, port))
        sock.listen(64)
        sock.setblocking(False)
    except OSError:
        sock.close()
        raise
    return sock


class _EmbeddedServer(uvicorn.Server):
    @contextlib.contextmanager
    def capture_signals(self) -> Iterator[None]:  # the main server owns process signals
        yield


class MetricsListener:
    def __init__(self, bind: str, registry: MetricsRegistry) -> None:
        self.host, self.port = parse_bind(bind)
        self._registry = registry
        self._server: _EmbeddedServer | None = None
        self._task: asyncio.Task[None] | None = None
        self._sock: socket.socket | None = None

    async def start(self) -> None:
        if not is_loopback(self.host):
            log.warning("metrics listener bound to non-loopback %s:%s (no auth on /metrics)",
                        self.host, self.port)
        sock = _bind_socket(self.host, self.port)  # OSError here, never sys.exit in a task
        config = uvicorn.Config(metrics_app(self._registry), lifespan="off",
                                log_level="warning", access_log=False)
        server = _EmbeddedServer(config)
        self._server = server
        self._sock = sock
        self._task = asyncio.get_running_loop().create_task(server.serve(sockets=[sock]))
        deadline = asyncio.get_running_loop().time() + STARTUP_TIMEOUT_S
        while not server.started:
            if self._task.done() or asyncio.get_running_loop().time() > deadline:
                await self.stop()
                raise RuntimeError(f"metrics listener failed to start on {self.host}:{self.port}")
            await asyncio.sleep(0.01)
        log.info("metrics listener on %s:%s", self.host, self.bound_port)

    @property
    def bound_port(self) -> int:
        """Actual port (useful with port 0 in tests)."""
        assert self._sock is not None
        return int(self._sock.getsockname()[1])

    async def stop(self) -> None:
        if self._server is None or self._task is None:
            return
        self._server.should_exit = True
        try:
            await asyncio.wait_for(self._task, SHUTDOWN_TIMEOUT_S)
        except (TimeoutError, SystemExit, OSError, asyncio.CancelledError):
            self._task.cancel()
        self._server = None
        self._task = None
        if self._sock is not None:
            self._sock.close()
            self._sock = None
