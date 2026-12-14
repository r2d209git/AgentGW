"""App wiring: a pure-ASGI middleware that binds the Observability + a request scope per request
and records request metrics, plus a wrapper that counts state backend failures (503)."""

from __future__ import annotations

import time
from collections.abc import Awaitable, Callable
from typing import Any

from aci_gateway.observability import hooks
from aci_gateway.observability.core import Observability

Scope = dict[str, Any]
Message = dict[str, Any]
Receive = Callable[[], Awaitable[Message]]
Send = Callable[[Message], Awaitable[None]]
AsgiApp = Callable[[Scope, Receive, Send], Awaitable[None]]


class ObservabilityMiddleware:
    """Every HTTP request runs with the app's Observability bound (deep hooks find it, and
    detached tasks inherit it); requests to `mcp_path` are counted and timed."""

    def __init__(self, app: AsgiApp, obs: Observability, mcp_path: str = "/mcp") -> None:
        self.app = app
        self.obs = obs
        self.mcp_path = mcp_path

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        obs_token = hooks.bind(self.obs)
        req, req_token = hooks.begin_request()
        status = 500
        start = time.perf_counter()

        async def send_wrapper(message: Message) -> None:
            nonlocal status
            if message["type"] == "http.response.start":
                status = int(message["status"])
            await send(message)

        try:
            await self.app(scope, receive, send_wrapper)
        finally:
            if scope.get("path") == self.mcp_path and scope.get("method") == "POST":
                try:
                    self.obs.on_request(req, status, time.perf_counter() - start)
                except Exception:  # pragma: no cover - never break the response
                    hooks._debug.exception("request metrics failed")
            hooks.end_request(req_token)
            hooks.unbind(obs_token)


def install_observability(app: Any, obs: Observability, *, mcp_path: str | None = None) -> None:
    """Call after the app's own exception handlers are registered."""
    from aci_gateway.state import StateStoreError

    config = getattr(app.state, "config", None)
    path = mcp_path or getattr(config, "mcp_path", "/mcp")
    app.add_middleware(ObservabilityMiddleware, obs=obs, mcp_path=path)
    inner = app.exception_handlers.get(StateStoreError)
    if inner is not None:
        async def state_error_handler(request: Any, exc: Exception) -> Any:
            hooks.observe_state_error()
            return await inner(request, exc)

        app.add_exception_handler(StateStoreError, state_error_handler)
    app.state.observability = obs
