"""Per-minute rate limits on the shared StateStore token bucket."""

from __future__ import annotations

from aci_gateway import errors
from aci_gateway.state import StateStore

SECONDS_PER_MINUTE = 60.0


class RpmLimiter:
    """Token bucket with capacity = rpm and refill = rpm/60 tokens per second."""

    def __init__(self, store: StateStore, rpm: int, subject: str) -> None:
        self._store = store
        self._capacity = float(rpm)
        self._refill = rpm / SECONDS_PER_MINUTE
        self._subject = subject

    async def check(self, key: str) -> None:
        allowed, retry_after, _remaining = await self._store.rate_limit(
            f"rl:{self._subject}:{key}", self._capacity, self._refill
        )
        if not allowed:
            raise errors.rate_limited(retry_after, self._subject)
