"""The single observability helper used by every code path (denials, alarms, upstream, ...).

The active `Observability` and the per-request scope live in context variables set by the ASGI
middleware (and by `Observability.start` for lifespan work), so deep call sites need no plumbing.
Outside an app every helper is a no-op, and no helper ever raises into the request path.
"""

from __future__ import annotations

import functools
import logging
import time
from collections.abc import Callable
from contextvars import ContextVar, Token
from dataclasses import dataclass
from types import TracebackType
from typing import Any, ParamSpec

from aci_gateway.observability.catalog import denial_reason, rpc_code_label

_P = ParamSpec("_P")
log = logging.getLogger("aci_gateway.alarm")
_debug = logging.getLogger("aci_gateway.observability")
_current: ContextVar[Any] = ContextVar("aci_observability", default=None)
_request: ContextVar[RequestScope | None] = ContextVar("aci_request_scope", default=None)
UNREACHABLE_PREFIX = "upstream unreachable"
_STATUS_TO_OUTCOME = {"ok": "ok", "tool_error": "tool_error", "upstream_error": "upstream_error",
                      "upstream_unknown": "unknown"}


@dataclass
class RequestScope:
    """Mutable per-request annotations (shared by reference with the middleware)."""

    tool: str | None = None
    agent: str | None = None
    agent_directory: str | None = None
    agent_keyid: str | None = None
    user_hash: str | None = None
    code: str | None = None
    result: str | None = None


def bind(obs: Any) -> Token[Any]:
    return _current.set(obs)


def unbind(token: Token[Any]) -> None:
    _current.reset(token)


def current() -> Any:
    return _current.get()


def begin_request() -> tuple[RequestScope, Token[RequestScope | None]]:
    scope = RequestScope()
    return scope, _request.set(scope)


def end_request(token: Token[RequestScope | None]) -> None:
    _request.reset(token)


def current_scope() -> RequestScope | None:
    return _request.get()


def _safe(fn: Callable[_P, None]) -> Callable[_P, None]:
    @functools.wraps(fn)
    def wrapper(*args: _P.args, **kwargs: _P.kwargs) -> None:
        try:
            fn(*args, **kwargs)
        except Exception:  # observability must never break a request
            _debug.exception("observability hook %s failed", fn.__name__)
    return wrapper


@_safe
def annotate(*, tool: str | None = None, agent: str | None = None,
             agent_directory: str | None = None, agent_keyid: str | None = None,
             user: str | None = None) -> None:
    """Tag the current request. `user` is the raw subject; only its hash is kept."""
    scope = _request.get()
    if scope is None:
        return
    for name, value in (("tool", tool), ("agent", agent), ("agent_directory", agent_directory),
                        ("agent_keyid", agent_keyid)):
        if value is not None:
            setattr(scope, name, value)
    obs = _current.get()
    if user is not None and obs is not None:
        scope.user_hash = obs.hash_user(user)


@_safe
def observe_error(exc: Any, code: str | None = None) -> None:
    """An AciError is about to become a response: set the request code, count denials."""
    code = code or str(getattr(exc, "code", "internal_error"))
    headers = getattr(exc, "headers", None) or {}
    reason = denial_reason(code, headers.get("WWW-Authenticate"))
    scope = _request.get()
    if scope is not None:
        scope.code = code
        scope.result = "denied" if reason else "error"
    obs = _current.get()
    if obs is not None and reason is not None:
        obs.on_denial(reason, code, str(getattr(exc, "message", "")), scope)


@_safe
def observe_rpc_error(code: int) -> None:
    scope = _request.get()
    if scope is not None:
        scope.code = rpc_code_label(code)
        scope.result = "error"


def alarm(kind: str, message: str, *, tool: str | None = None, agent: str | None = None,
          user: str | None = None, request_id: str | None = None,
          exc_info: Any = None) -> None:
    """Log `ALARM <kind> ...` at ERROR and record aci_alarms_total + a persisted alarm event."""
    log.error("ALARM %s tool=%s agent=%s user=%s request_id=%s: %s", kind, tool, agent, user,
              request_id, message, exc_info=exc_info)
    _record_alarm(kind, message, tool, agent, user)


@_safe
def _record_alarm(kind: str, message: str, tool: str | None, agent: str | None,
                  user: str | None) -> None:
    obs = _current.get()
    if obs is not None:
        obs.on_alarm(kind, message, tool=tool, agent=agent, user=user)


def classify_upstream_error(exc: BaseException) -> str:
    from aci_gateway import errors  # lazy: errors imports this module
    from aci_gateway.jsonrpc import RpcError

    if isinstance(exc, errors.UpstreamOutcomeUnknown):
        return "unknown"
    if isinstance(exc, errors.AciError):
        return "not_sent" if exc.message.startswith(UNREACHABLE_PREFIX) else "upstream_error"
    if isinstance(exc, RpcError):
        return "tool_error"
    return "unknown"  # cancelled / unexpected: the request may have left


class UpstreamTimer:
    """`with track_upstream() as t: result = await call(); t.status(result.status)`"""

    def __init__(self) -> None:
        self._start = 0.0
        self._status: str | None = None

    def __enter__(self) -> UpstreamTimer:
        self._start = time.perf_counter()
        return self

    def status(self, status: str) -> None:
        self._status = status

    def __exit__(self, et: type[BaseException] | None, exc: BaseException | None,
                 tb: TracebackType | None) -> None:
        duration = time.perf_counter() - self._start
        if exc is not None:
            outcome = classify_upstream_error(exc)
        else:
            outcome = _STATUS_TO_OUTCOME.get(self._status or "ok", "ok")
        _emit("on_upstream", outcome, duration)


def track_upstream() -> UpstreamTimer:
    return UpstreamTimer()


@_safe
def _emit(method: str, *args: Any) -> None:
    obs = _current.get()
    if obs is not None:
        getattr(obs, method)(*args)


def observe_idempotency(state: str) -> None:
    _emit("on_idempotency", state)


def observe_ciba(outcome: str, detail: str | None = None) -> None:
    _emit("on_ciba", outcome, detail, _request.get())


def observe_directory(outcome: str, url: str, detail: str | None = None) -> None:
    _emit("on_directory", outcome, url, detail)


def observe_receipt(result: str) -> None:
    _emit("on_receipt", result)


def observe_state_error() -> None:
    _emit("on_state_error")
