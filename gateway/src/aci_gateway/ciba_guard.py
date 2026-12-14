"""P9: CIBA anti-fatigue — bound how many approval pushes an agent can send to a user.

* at most one pending CIBA request per user (else 429 with Retry-After),
* `authorization.ciba.max_per_minute` requests per user (token bucket, else 429),
* DENIALS_FOR_COOLDOWN consecutive denials -> COOLDOWN_S cooldown during which step-up is
  refused with 403 aci_step_up_denied without contacting the authorization server.

State lives in the shared StateStore, built only from its counter primitives: consume_limit with
max_uses=0 is a read-only probe (a denied consume never writes), release_limit decrements.
"""

from __future__ import annotations

import json
import logging
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

import aci_core

from aci_gateway import errors
from aci_gateway.config import CibaConfig
from aci_gateway.state import StateStore

DENIALS_FOR_COOLDOWN = 3
COOLDOWN_S = 600
PENDING_SLACK_S = 60  # pending marker outlives the CIBA timeout in case a release is lost
log = logging.getLogger("aci_gateway.ciba_guard")


def _user_id(user: str) -> str:
    return aci_core.sha256_b64url(json.dumps(user).encode("utf-8"))


class CibaGuard:
    def __init__(self, store: StateStore, cfg: CibaConfig) -> None:
        self._store = store
        self._cfg = cfg

    async def _count(self, key: str) -> int:
        probe = await self._store.consume_limit(key, 0, None, 0, 1)  # max_uses=0: never writes
        return probe.used_count

    async def _incr(self, key: str, ttl_s: int) -> int:
        return (await self._store.consume_limit(key, 0, None, None, ttl_s)).used_count

    async def _reset(self, key: str) -> None:
        for _ in range(await self._count(key)):
            await self._store.release_limit(key, 0)

    @asynccontextmanager
    async def slot(self, user: str) -> AsyncIterator[None]:
        """Admit one approval request for `user`; the pending slot is freed on exit."""
        uid = _user_id(user)
        if await self._count(f"ciba:cool:{uid}") > 0:
            log.warning("CIBA cooldown active user=%s", user)
            raise errors.step_up_denied(message="too many denied approvals; try again later")
        pending_key = f"ciba:pending:{uid}"
        pending_ttl = int(self._cfg.timeout_s) + PENDING_SLACK_S
        admitted = await self._store.consume_limit(pending_key, 0, None, 1, pending_ttl)
        if not admitted.allowed:
            raise errors.rate_limited(self._cfg.poll_interval_s, "pending approval requests")
        try:
            per_min = float(self._cfg.max_per_minute)
            ok, retry_after, _ = await self._store.rate_limit(f"ciba:rpm:{uid}", per_min,
                                                              per_min / 60.0)
            if not ok:
                raise errors.rate_limited(retry_after, "approval requests")
            yield
        finally:
            await self._store.release_limit(pending_key, 0)

    async def record(self, user: str, status: str) -> None:
        """Track consecutive denials; an approval resets the streak (timeouts do not count)."""
        uid = _user_id(user)
        denials_key = f"ciba:denials:{uid}"
        if status == "approved":
            await self._reset(denials_key)
        elif status == "denied":
            if await self._incr(denials_key, COOLDOWN_S) >= DENIALS_FOR_COOLDOWN:
                log.warning("CIBA cooldown started user=%s", user)
                await self._incr(f"ciba:cool:{uid}", COOLDOWN_S)
                await self._reset(denials_key)
