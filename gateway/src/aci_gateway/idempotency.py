"""Idempotency-Key (IETF httpapi draft) for mutating tools: parse, fingerprint, store, replay."""

from __future__ import annotations

import json
import re

import aci_core
from fastapi import Response
from fastapi.responses import JSONResponse

from aci_gateway import errors
from aci_gateway.observability.hooks import alarm, observe_idempotency
from aci_gateway.receipts import args_sha256
from aci_gateway.state import StateStore, StoredResponse

_SF_STRING = re.compile(r'^"([\x20\x21\x23-\x5b\x5d-\x7e]{1,255})"$')  # printable, no " or \
_STORED_HEADERS = ("content-type", "aci-receipt", "aci-receipt-status", "www-authenticate")
REPLAY_HEADER = "Idempotent-Replayed"
QUOTA_RETRY_AFTER_S = 60.0


def parse_idempotency_key(header: str | None) -> str:
    if header is None:
        raise errors.idempotency_error("Idempotency-Key header is required for this tool")
    match = _SF_STRING.match(header.strip())
    if not match:
        raise errors.idempotency_error(
            "Idempotency-Key must be a structured-field string of 1-255 printable characters"
        )
    return match.group(1)


def fingerprint(tool_name: str, arguments: dict[str, object]) -> str:
    return f"{tool_name}:{args_sha256(arguments)}"


def store_key(agent: str, user: str, key: str) -> str:
    """Scope keys to (agent, user) so callers can never observe each other's responses."""
    digest = aci_core.sha256_b64url(json.dumps([agent, user, key]).encode("utf-8"))
    return f"idem:{digest}"


def upstream_key(agent: str, user: str, key: str) -> str:
    """P1: key forwarded to the upstream (hex, so it is a valid sf-string) for its own dedupe."""
    return aci_core.sha256_hex(json.dumps([agent, user, key]).encode("utf-8"))


def to_stored(response: Response) -> StoredResponse:
    headers = tuple((k, v) for k, v in response.headers.items() if k in _STORED_HEADERS)
    return StoredResponse(status=response.status_code, headers=headers, body=bytes(response.body))


def replay(stored: StoredResponse, msg_id: str | int | None) -> Response:
    """Rebuild the stored final response; JSON-RPC ids are rewritten to the current request."""
    headers = {k: v for k, v in stored.headers if k != "content-type"}
    headers[REPLAY_HEADER] = "true"
    try:
        body = json.loads(stored.body)
    except ValueError:
        return Response(stored.body, status_code=stored.status, headers=headers)
    if isinstance(body, dict) and body.get("jsonrpc") == "2.0":
        body = {**body, "id": msg_id}
    return JSONResponse(body, status_code=stored.status, headers=headers)


class IdempotencyGuard:
    """in_flight_ttl_s bounds how long a crashed request blocks its key (P8); complete() then
    stores the final response for its own TTL (full, or shorter for denials, P2)."""

    def __init__(self, store: StateStore, *, in_flight_ttl_s: int, max_per_owner: int) -> None:
        self._store = store
        self._in_flight_ttl = in_flight_ttl_s
        self._max_per_owner = max_per_owner

    async def begin(self, key: str, fp: str, owner: str) -> StoredResponse | None:
        """None -> caller owns the key; StoredResponse -> replay it."""
        result = await self._store.idem_begin(key, fp, self._in_flight_ttl, owner=owner,
                                              max_per_owner=self._max_per_owner)
        observe_idempotency(result.state)
        if result.state == "quota":
            raise errors.rate_limited(QUOTA_RETRY_AFTER_S, "idempotency keys")
        if result.state == "done":
            assert result.response is not None
            return result.response
        if result.state == "conflict":
            raise errors.idempotency_error(
                "Idempotency-Key was already used with a different request", 422)
        if result.state == "in_flight":
            raise errors.idempotency_error("a request with this Idempotency-Key is in progress", 409)
        return None

    async def complete(self, key: str, response: Response, ttl_s: int) -> None:
        """P8: the mutation already happened -> never turn a storage failure into an error
        response; alarm and let the in-flight entry expire on its short TTL."""
        try:
            await self._store.idem_complete(key, to_stored(response), ttl_s)
        except Exception as exc:
            alarm("idem_complete_failed", f"key={key} status={response.status_code}",
                  exc_info=exc)

    async def abort(self, key: str) -> None:
        await self._store.idem_abort(key)
