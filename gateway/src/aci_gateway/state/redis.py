"""Redis StateStore (redis.asyncio): atomic Lua scripts + SET NX EX. Shared across gateway instances.

Token-bucket time comes from the injected clock (default time.time); keep instance clocks in sync (NTP).
Every Redis failure is raised as StateStoreError (callers fail closed).
Idempotency scripts touch two keys (entry + per-owner index), so Redis Cluster is not supported
(single primary / Sentinel only).
"""

from __future__ import annotations

import base64
import json
import math
import time
from typing import Any

import redis.asyncio as aioredis
from redis.exceptions import RedisError

from aci_gateway.state import _lua
from aci_gateway.state.base import (
    DEFAULT_MAX_IDEM_KEYS_PER_OWNER,
    Clock,
    IdemResult,
    LimitResult,
    StateStoreError,
    StoredResponse,
)


def _encode_response(resp: StoredResponse) -> str:
    return json.dumps(
        {
            "status": resp.status,
            "headers": [list(h) for h in resp.headers],
            "body": base64.b64encode(resp.body).decode("ascii"),
        },
        separators=(",", ":"),
    )


def _decode_response(raw: bytes | str) -> StoredResponse:
    doc = json.loads(raw)
    headers = tuple((str(k), str(v)) for k, v in doc["headers"])
    return StoredResponse(int(doc["status"]), headers, base64.b64decode(doc["body"]))


def _text(value: bytes | str) -> str:
    return value.decode("utf-8") if isinstance(value, bytes) else value


class RedisStateStore:
    def __init__(
        self, client: aioredis.Redis, *, key_prefix: str = "aci:", clock: Clock = time.time
    ) -> None:
        self._r = client
        self._prefix = key_prefix
        self._clock = clock
        self._scripts = {
            name: client.register_script(getattr(_lua, name))
            for name in (
                "TOKEN_BUCKET", "IDEM_BEGIN", "IDEM_COMPLETE", "IDEM_ABORT",
                "CONSUME_LIMIT", "RELEASE_LIMIT",
            )
        }

    @classmethod
    def from_url(cls, url: str, *, key_prefix: str = "aci:", clock: Clock = time.time) -> RedisStateStore:
        return cls(aioredis.from_url(url), key_prefix=key_prefix, clock=clock)

    def _k(self, key: str) -> str:
        return self._prefix + key

    async def _run(self, script: str, key: str, *args: Any, extra_keys: tuple[str, ...] = ()) -> Any:
        keys = [self._k(key), *(self._k(k) for k in extra_keys)]
        try:
            return await self._scripts[script](keys=keys, args=list(args))
        except RedisError as exc:
            raise StateStoreError(f"redis state store error: {exc}") from exc

    async def rate_limit(
        self, key: str, capacity: float, refill_per_sec: float, cost: float = 1.0
    ) -> tuple[bool, float, float]:
        if not (capacity > 0 and refill_per_sec >= 0 and cost >= 0):
            raise ValueError("invalid token bucket parameters")
        allowed, retry, remaining = await self._run(
            "TOKEN_BUCKET", "rl:" + key, repr(float(capacity)), repr(float(refill_per_sec)),
            repr(float(cost)), repr(float(self._clock())),
        )
        retry_s = float(_text(retry))
        return bool(allowed), (math.inf if retry_s < 0 else retry_s), float(_text(remaining))

    async def check_and_insert_nonce(self, key: str, ttl_s: int) -> bool:
        if ttl_s <= 0:
            raise ValueError("ttl_s must be > 0")
        try:
            return bool(await self._r.set(self._k("nonce:" + key), b"1", nx=True, ex=ttl_s))
        except RedisError as exc:
            raise StateStoreError(f"redis state store error: {exc}") from exc

    async def idem_begin(
        self, key: str, fingerprint: str, ttl_s: int, owner: str | None = None,
        max_per_owner: int = DEFAULT_MAX_IDEM_KEYS_PER_OWNER,
    ) -> IdemResult:
        reply = await self._run(
            "IDEM_BEGIN", "idem:" + key, fingerprint, int(ttl_s), repr(float(self._clock())),
            "0" if owner is None else "1", int(max_per_owner),
            extra_keys=("idemown:" + (owner or ""),),
        )
        state = _text(reply[0])
        if state == "done":
            return IdemResult("done", _decode_response(reply[1]))
        return IdemResult(state)  # type: ignore[arg-type]

    async def idem_complete(self, key: str, response: StoredResponse, ttl_s: int) -> None:
        await self._run(
            "IDEM_COMPLETE", "idem:" + key, _encode_response(response), int(ttl_s),
            repr(float(self._clock())),
        )

    async def idem_abort(self, key: str) -> None:
        await self._run("IDEM_ABORT", "idem:" + key)

    async def consume_limit(
        self, key: str, amount: int, max_amount: int | None, max_uses: int | None, ttl_s: int
    ) -> LimitResult:
        allowed, used_amount, used_count, reason = await self._run(
            "CONSUME_LIMIT", "limit:" + key, int(amount),
            "" if max_amount is None else int(max_amount),
            "" if max_uses is None else int(max_uses), int(ttl_s),
        )
        reason_s = _text(reason)
        return LimitResult(bool(allowed), int(used_amount), int(used_count), reason_s or None)

    async def release_limit(self, key: str, amount: int) -> None:
        await self._run("RELEASE_LIMIT", "limit:" + key, int(amount))

    async def health(self) -> dict[str, Any]:
        """Admin view (phase 4): PING round trip and DBSIZE (O(1)); errors are reported."""
        start = time.perf_counter()
        try:
            await self._r.ping()
            ping_ms = round((time.perf_counter() - start) * 1000, 2)
            size = int(await self._r.dbsize())
        except RedisError as exc:
            return {"backend": "redis", "ok": False, "ping_ms": None, "keys": None,
                    "error": type(exc).__name__}
        return {"backend": "redis", "ok": True, "ping_ms": ping_ms, "keys": {"db_total": size}}

    async def aclose(self) -> None:
        await self._r.aclose()
