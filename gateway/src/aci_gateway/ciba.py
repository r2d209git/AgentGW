"""CIBA step-up approval (OpenID CIBA poll mode) and gateway-rendered binding messages."""

from __future__ import annotations

import asyncio
import logging
import os
import string
import unicodedata
from collections.abc import Awaitable, Callable, Mapping
from dataclasses import dataclass
from typing import Any, Literal, Protocol

import httpx

from aci_gateway import errors
from aci_gateway.config import CibaConfig
from aci_gateway.jsonrpc import INVALID_PARAMS, RpcError
from aci_gateway.observability.hooks import observe_ciba

CIBA_GRANT = "urn:openid:params:grant-type:ciba"
MAX_FIELD_CHARS = 64
MAX_MESSAGE_CHARS = 200
SLOW_DOWN_STEP_S = 5.0
MAX_POLL_INTERVAL_S = 30.0  # cap for repeated slow_down (keeps polling inside the in-flight TTL)

Sleep = Callable[[float], Awaitable[None]]
log = logging.getLogger("aci_gateway.ciba")


def _unavailable(detail: str, *args: Any) -> errors.AciError:
    """P10: the client only sees `step_up_unavailable`; the AS detail goes to the log."""
    log.warning("CIBA failure: " + detail, *args)
    observe_ciba("unavailable", "step-up unavailable (authorization server failure)")
    return errors.step_up_unavailable()


@dataclass(frozen=True)
class ApprovalOutcome:
    status: Literal["approved", "denied", "timeout"]
    ref: str | None  # auth_req_id

    def receipt_approval(self) -> dict[str, Any]:
        return {"type": "ciba", "ref": self.ref, "status": self.status}


class CibaClient(Protocol):
    async def request_approval(
        self, *, login_hint: str, binding_message: str, scope: str
    ) -> ApprovalOutcome: ...


def _clean(value: Any) -> str:
    """Scalar argument -> single-line text without control/format characters, bounded length."""
    text = "".join(" " if unicodedata.category(ch).startswith("C") else ch for ch in str(value))
    return " ".join(text.split())[:MAX_FIELD_CHARS]


def render_binding_message(
    template: str | None, *, service: str, tool: str, arguments: Mapping[str, Any]
) -> str:
    """Render the approval text from the operator's template and validated scalar arguments.

    Agent-supplied strings are only substituted into operator-defined placeholders, after
    stripping control characters and truncating; agents never supply the message itself.
    """
    tmpl = template or "{service}: {tool} 승인 요청"
    values: dict[str, Any] = {"service": service, "tool": tool}
    for _text, name, _spec, _conv in string.Formatter().parse(tmpl):
        if name is None or name in values:
            continue
        if name not in arguments:
            raise RpcError(INVALID_PARAMS, f"missing argument {name!r} required for approval")
        value = arguments[name]
        if isinstance(value, bool) or not isinstance(value, str | int | float):
            raise RpcError(INVALID_PARAMS, f"argument {name!r} must be a scalar for approval")
        values[name] = value if isinstance(value, int | float) else _clean(value)
    try:
        message = tmpl.format_map(values)
    except (ValueError, TypeError) as exc:
        raise RpcError(INVALID_PARAMS, f"arguments do not fit the approval template: {exc}") from exc
    message = "".join(ch for ch in message if not unicodedata.category(ch).startswith("C"))
    return message[:MAX_MESSAGE_CHARS]


def _json(resp: httpx.Response) -> dict[str, Any]:
    try:
        doc = resp.json()
    except (ValueError, RecursionError):
        return {}
    return doc if isinstance(doc, dict) else {}


class HttpCibaClient:
    """Poll-mode CIBA client against the service's authorization server."""

    def __init__(
        self, cfg: CibaConfig, client: httpx.AsyncClient, *,
        clock: Callable[[], float], sleep: Sleep = asyncio.sleep,
    ) -> None:
        self._cfg = cfg
        self._client = client
        self._clock = clock
        self._sleep = sleep

    def _auth(self) -> tuple[dict[str, str], httpx.BasicAuth | None]:
        if self._cfg.client_auth == "client_secret_basic":
            secret = os.environ.get(self._cfg.client_secret_env or "", "")
            if not secret:
                raise _unavailable("client secret env %s is empty", self._cfg.client_secret_env)
            return {}, httpx.BasicAuth(self._cfg.client_id, secret)
        return {"client_id": self._cfg.client_id}, None

    async def _post(self, url: str, form: dict[str, str]) -> httpx.Response:
        extra, auth = self._auth()
        try:
            if auth is None:
                return await self._client.post(url, data={**form, **extra}, timeout=10.0)
            return await self._client.post(url, data=form, auth=auth, timeout=10.0)
        except httpx.HTTPError as exc:
            raise _unavailable("authorization server unreachable: %r", exc) from exc

    async def request_approval(
        self, *, login_hint: str, binding_message: str, scope: str
    ) -> ApprovalOutcome:
        resp = await self._post(self._cfg.endpoint, {
            "scope": f"openid {scope}", "login_hint": login_hint,
            "binding_message": binding_message,
            "requested_expiry": str(int(self._cfg.timeout_s)),
        })
        body = _json(resp)
        auth_req_id = body.get("auth_req_id")
        if resp.status_code != 200 or not isinstance(auth_req_id, str):
            if body.get("error") == "access_denied":
                return ApprovalOutcome("denied", None)
            raise _unavailable("request rejected: HTTP %s error=%r", resp.status_code,
                               body.get("error"))
        raw_interval = body.get("interval")
        valid = isinstance(raw_interval, int | float) and not isinstance(raw_interval, bool)
        interval = float(raw_interval) if valid and raw_interval > 0 else self._cfg.poll_interval_s
        return await self._poll(auth_req_id, interval)

    async def _poll(self, auth_req_id: str, interval: float) -> ApprovalOutcome:
        deadline = self._clock() + self._cfg.timeout_s
        while self._clock() < deadline:
            await self._sleep(min(interval, max(deadline - self._clock(), 0.0)))
            resp = await self._post(self._cfg.token_endpoint,
                                    {"grant_type": CIBA_GRANT, "auth_req_id": auth_req_id})
            if resp.status_code == 200:
                return ApprovalOutcome("approved", auth_req_id)
            error = _json(resp).get("error")
            if error == "slow_down":
                interval = min(interval + SLOW_DOWN_STEP_S, MAX_POLL_INTERVAL_S)
            elif error == "access_denied":
                return ApprovalOutcome("denied", auth_req_id)
            elif error == "expired_token":
                break
            elif error != "authorization_pending":
                raise _unavailable("token endpoint error=%r", error)
        return ApprovalOutcome("timeout", auth_req_id)
