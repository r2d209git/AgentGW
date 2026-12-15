"""Shared admin API plumbing: state, errors, auth dependencies, bounded JSON bodies."""

from __future__ import annotations

import inspect
import json
import logging
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from typing import Any

from agentgw.plugin import PluginContext
from fastapi import Request
from fastapi.responses import JSONResponse

from agentgw_admin.auth import FailureLimiter, Principal, TokenAuth
from agentgw_admin.config import AdminConfig, Role

log = logging.getLogger("agentgw_admin")


@dataclass(frozen=True)
class AdminState:
    ctx: PluginContext
    cfg: AdminConfig
    auth: TokenAuth
    limiter: FailureLimiter


class AdminError(Exception):
    def __init__(self, status: int, error: str, message: str,
                 headers: dict[str, str] | None = None) -> None:
        super().__init__(message)
        self.status = status
        self.error = error
        self.message = message
        self.headers = headers or {}

    def to_response(self, extra: dict[str, Any] | None = None) -> JSONResponse:
        body = {"error": self.error, "message": self.message, **(extra or {})}
        return JSONResponse(body, status_code=self.status, headers=self.headers)


def bad_request(message: str) -> AdminError:
    return AdminError(400, "agentgw_admin_bad_request", message)


def not_found(message: str = "not found") -> AdminError:
    return AdminError(404, "agentgw_admin_not_found", message)


def admin_state(request: Request) -> AdminState:
    state: AdminState = request.app.state.admin
    return state


def _client_ip(request: Request) -> str:
    return request.client.host if request.client else "unknown"


def require(role: Role) -> Callable[[Request], Awaitable[Principal]]:
    """Dependency: authenticated principal with at least `role`."""

    async def dependency(request: Request) -> Principal:
        st = admin_state(request)
        ip = _client_ip(request)
        # A6: authenticate first; a valid token is never locked out by other clients' failures
        principal = st.auth.authenticate(request.headers.get("authorization"))
        if principal is None:
            retry = st.limiter.retry_after(ip)
            if retry is not None:  # locked IP: no further counting (bounded window)
                raise AdminError(429, "agentgw_admin_rate_limited",
                                 "too many failed authentication attempts; try again later",
                                 {"Retry-After": str(retry)})
            st.limiter.record_failure(ip)
            log.warning("admin auth failed ip=%s %s %s", ip, request.method, request.url.path)
            raise AdminError(401, "agentgw_admin_unauthorized", "a valid admin token is required",
                             {"WWW-Authenticate": 'Bearer realm="agentgw-admin"'})
        if not principal.allows(role):
            log.warning("admin forbidden %s %s by %s", request.method, request.url.path,
                        principal.name)
            raise AdminError(403, "agentgw_admin_forbidden", f"this action requires the {role} role")
        log.info("admin %s %s by %s", request.method, request.url.path, principal.name)
        return principal

    return dependency


require_viewer = require("viewer")
require_editor = require("editor")


def _no_constants(name: str) -> Any:
    raise ValueError(f"invalid JSON constant {name}")


async def read_json(request: Request) -> Any:
    """JSON request body with a byte cap (413) and strict parsing (400)."""
    limit = admin_state(request).cfg.max_body_bytes
    ctype = request.headers.get("content-type", "").split(";")[0].strip().lower()
    if ctype != "application/json":
        raise AdminError(415, "agentgw_admin_unsupported_media_type",
                         "Content-Type must be application/json")
    declared = request.headers.get("content-length")
    if declared is not None and (not declared.isdigit() or int(declared) > limit):
        raise AdminError(413, "agentgw_admin_too_large", "request body too large")
    body = bytearray()
    async for chunk in request.stream():
        body.extend(chunk)
        if len(body) > limit:
            raise AdminError(413, "agentgw_admin_too_large", "request body too large")
    try:
        return json.loads(body, parse_constant=_no_constants)
    except (ValueError, RecursionError):
        raise bad_request("request body is not valid JSON") from None


async def resolve(value: Any) -> Any:
    """Await query results that are coroutines; pass plain values through."""
    return await value if inspect.isawaitable(value) else value


def queries(request: Request) -> Any:
    q = admin_state(request).ctx.queries
    if q is None:
        raise AdminError(503, "agentgw_admin_unavailable", "observability is not available")
    return q
