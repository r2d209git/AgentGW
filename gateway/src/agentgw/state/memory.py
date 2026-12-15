"""In-process StateStore: wraps agentgw_core.RateLimiter / NonceCache; bounded; clock-injectable.

Single event loop only: every method runs without awaiting inside its critical section, so each
operation is atomic with respect to other coroutines. Not shared across processes (use Redis).
"""

from __future__ import annotations

import logging
import time
from typing import Any
from pathlib import Path
from collections import OrderedDict
from dataclasses import dataclass

import agentgw_core

from agentgw.state.base import (
    DEFAULT_MAX_IDEM_KEYS_PER_OWNER,
    Clock,
    IdemResult,
    LimitResult,
    StateStoreError,
    StoredResponse,
    limit_decision,
)
from agentgw.state.idem_memory import IdemTable
from agentgw.state.lock import ProcessLock

DEFAULT_MAX_KEYS = 100_000
DEFAULT_MAX_NONCES = 1_000_000
log = logging.getLogger("agentgw.state.memory")
MAX_BUCKET_CONFIGS = 64  # distinct (capacity, refill) / ttl combinations


@dataclass(frozen=True)
class _LimitEntry:
    used_amount: int
    used_count: int
    expires_at: float


class _BoundedTtlMap:
    """Insertion-ordered map with per-entry expiry; fail-closed when full of live entries."""

    def __init__(self, max_entries: int, what: str) -> None:
        self._data: OrderedDict[str, _LimitEntry] = OrderedDict()
        self._max = max_entries
        self._what = what

    def get(self, key: str, now: float) -> _LimitEntry | None:
        entry = self._data.get(key)
        if entry is not None and entry.expires_at <= now:
            del self._data[key]
            return None
        return entry

    def put(self, key: str, entry: _LimitEntry, now: float) -> None:
        if key not in self._data and len(self._data) >= self._max:
            self._purge(now)
            if len(self._data) >= self._max:
                raise StateStoreError(f"{self._what} store is full")
        self._data[key] = entry

    def __len__(self) -> int:
        return len(self._data)

    def _purge(self, now: float) -> None:
        expired = [k for k, v in self._data.items() if v.expires_at <= now]
        for k in expired:
            del self._data[k]


class MemoryStateStore:
    def __init__(
        self,
        *,
        key_prefix: str = "aci:",
        clock: Clock = time.time,
        max_keys: int = DEFAULT_MAX_KEYS,
        max_nonces: int = DEFAULT_MAX_NONCES,
        lock_path: Path | None = None,
    ) -> None:
        self._lock = ProcessLock(lock_path) if lock_path is not None else None
        self._prefix = key_prefix
        self._clock = clock
        self._max_keys = max_keys
        self._max_nonces = max_nonces
        self._buckets: OrderedDict[tuple[float, float], agentgw_core.RateLimiter] = OrderedDict()
        self._nonces: dict[int, agentgw_core.NonceCache] = {}
        self._idem = IdemTable(max_keys)
        self._limits = _BoundedTtlMap(max_keys, "limit")

    def _k(self, key: str) -> str:
        return self._prefix + key

    async def rate_limit(
        self, key: str, capacity: float, refill_per_sec: float, cost: float = 1.0
    ) -> tuple[bool, float, float]:
        bucket = self._bucket_for((float(capacity), float(refill_per_sec)))
        allowed, retry_after, remaining = bucket.check(self._k(key), self._clock(), cost)
        return bool(allowed), float(retry_after), float(remaining)

    def _bucket_for(self, cfg: tuple[float, float]) -> agentgw_core.RateLimiter:
        """A2: one limiter per (capacity, refill), LRU-bounded. Hot reloads create new configs;
        the least recently used one (a config the current snapshot no longer uses) is evicted
        instead of failing, so repeated tuning can never turn into 503s."""
        bucket = self._buckets.get(cfg)
        if bucket is not None:
            self._buckets.move_to_end(cfg)
            return bucket
        while len(self._buckets) >= MAX_BUCKET_CONFIGS:
            evicted, _ = self._buckets.popitem(last=False)
            log.info("evicted idle rate-limit config capacity=%s refill=%s", *evicted)
        bucket = agentgw_core.RateLimiter(cfg[0], cfg[1], self._max_keys)
        self._buckets[cfg] = bucket
        return bucket

    async def check_and_insert_nonce(self, key: str, ttl_s: int) -> bool:
        return bool(self._nonce_cache(ttl_s).check_and_insert(self._k(key), int(self._clock())))

    def _nonce_cache(self, ttl_s: int) -> agentgw_core.NonceCache:
        """Nonce TTLs come from restart-only settings, so only a few exist. Caches are never
        evicted (that would forget seen nonces); when the cap is reached a cache with a longer
        TTL is reused, which only makes replay detection stricter."""
        cache = self._nonces.get(ttl_s)
        if cache is not None:
            return cache
        if len(self._nonces) >= MAX_BUCKET_CONFIGS:
            longer = [t for t in self._nonces if t >= ttl_s]
            if not longer:
                raise StateStoreError("too many distinct nonce TTLs")
            return self._nonces[min(longer)]
        cache = agentgw_core.NonceCache(ttl_s, self._max_nonces)
        self._nonces[ttl_s] = cache
        return cache

    async def idem_begin(
        self, key: str, fingerprint: str, ttl_s: int, owner: str | None = None,
        max_per_owner: int = DEFAULT_MAX_IDEM_KEYS_PER_OWNER,
    ) -> IdemResult:
        now = self._clock()
        return self._idem.begin(self._k(key), fingerprint, now + ttl_s, owner, max_per_owner, now)

    async def idem_complete(self, key: str, response: StoredResponse, ttl_s: int) -> None:
        now = self._clock()
        self._idem.complete(self._k(key), response, now + ttl_s, now)

    async def idem_abort(self, key: str) -> None:
        self._idem.abort(self._k(key), self._clock())

    async def consume_limit(
        self, key: str, amount: int, max_amount: int | None, max_uses: int | None, ttl_s: int
    ) -> LimitResult:
        now = self._clock()
        entry = self._limits.get(self._k(key), now)
        used_amount, used_count, expires = (0, 0, 0.0)
        if isinstance(entry, _LimitEntry):
            used_amount, used_count, expires = entry.used_amount, entry.used_count, entry.expires_at
        result = limit_decision(used_amount, used_count, amount, max_amount, max_uses)
        if result.allowed:
            new = _LimitEntry(result.used_amount, result.used_count, max(expires, now + ttl_s))
            self._limits.put(self._k(key), new, now)
        return result

    async def release_limit(self, key: str, amount: int) -> None:
        entry = self._limits.get(self._k(key), self._clock())
        if not isinstance(entry, _LimitEntry):
            return
        released = _LimitEntry(
            max(entry.used_amount - amount, 0), max(entry.used_count - 1, 0), entry.expires_at
        )
        self._limits.put(self._k(key), released, self._clock())

    async def health(self) -> dict[str, Any]:
        """Admin view (phase 4): always reachable; key counts are cheap in-process lengths."""
        return {"backend": "memory", "ok": True, "ping_ms": 0.0,
                "keys": {"idempotency": len(self._idem), "limits": len(self._limits),
                         "rate_limit_configs": len(self._buckets),
                         "nonce_configs": len(self._nonces)}}

    async def aclose(self) -> None:
        if self._lock is not None:
            self._lock.close()
        self._buckets.clear()
        self._nonces.clear()
