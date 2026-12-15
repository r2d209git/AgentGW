"""Bounded caches and fetch throttling for agent key directories (security review R5/R7)."""

from __future__ import annotations

from collections import OrderedDict
from collections.abc import Callable
from dataclasses import dataclass

import agentgw_core

DEFAULT_MAX_ENTRIES = 10_000
STALE_IF_ERROR_S = 3600  # serve a stale copy at most this long past expiry, then fail closed
NEGATIVE_TTL_S = 30  # failed fetches are not retried for this long
MAX_INFLIGHT_GLOBAL = 32
MAX_INFLIGHT_PER_ORIGIN = 2
ORIGIN_FETCH_BURST = 5.0  # per-origin token bucket: 5 fetches burst, 5 per minute sustained
ORIGIN_FETCH_PER_S = 5.0 / 60.0
GLOBAL_FETCH_BURST = 60.0  # global token bucket: 60 burst, 1 fetch per second sustained
GLOBAL_FETCH_PER_S = 1.0
# P6/N4: refreshes of signature-verified URLs use their own budget, so unseen URLs can't starve
# them; a per-origin bucket + concurrency 1 per origin keeps one origin from exhausting the global cap.
MAX_INFLIGHT_REFRESH = 16
REFRESH_FETCH_BURST = 120.0  # global refresh bucket
REFRESH_FETCH_PER_S = 2.0
ORIGIN_REFRESH_BURST = 2.0  # per-origin refresh bucket: 2 burst, 1 per minute sustained
ORIGIN_REFRESH_PER_S = 1.0 / 60.0

Clock = Callable[[], float]


@dataclass(frozen=True)
class CacheEntry:
    jwks_json: str
    expires_at: float

    def fresh(self, now: float) -> bool:
        return now < self.expires_at

    def usable_stale(self, now: float) -> bool:
        return now <= self.expires_at + STALE_IF_ERROR_S


class LruTtlCache:
    """Size-bounded LRU of positive (JWKS) and negative (until-timestamp) entries."""

    def __init__(self, max_entries: int = DEFAULT_MAX_ENTRIES) -> None:
        if max_entries < 1:
            raise ValueError("max_entries must be >= 1")
        self._max = max_entries
        self._positive: OrderedDict[str, CacheEntry] = OrderedDict()
        self._negative: OrderedDict[str, float] = OrderedDict()
        self._known: OrderedDict[str, None] = OrderedDict()  # URLs verified at least once

    def get(self, url: str) -> CacheEntry | None:
        entry = self._positive.get(url)
        if entry is not None:
            self._positive.move_to_end(url)
        return entry

    def put(self, url: str, entry: CacheEntry) -> None:
        self._negative.pop(url, None)
        self._positive[url] = entry
        self._positive.move_to_end(url)
        while len(self._positive) > self._max:
            self._positive.popitem(last=False)

    def mark_known(self, url: str) -> bool:
        """Promote a cached URL to "known" (its key verified a request signature, N4)."""
        if url not in self._positive:
            return False
        self._known[url] = None
        self._known.move_to_end(url)
        while len(self._known) > self._max:
            self._known.popitem(last=False)
        return True

    def is_known(self, url: str) -> bool:
        return url in self._known

    def forget(self, url: str) -> None:
        """Authoritative removal (404/410, blocked): drop the entry and its refresh privilege."""
        self._positive.pop(url, None)
        self._known.pop(url, None)

    def evict(self, url: str) -> None:
        self._positive.pop(url, None)

    def mark_failed(self, url: str, until: float) -> None:
        self._negative[url] = until
        self._negative.move_to_end(url)
        while len(self._negative) > self._max:
            self._negative.popitem(last=False)

    def recently_failed(self, url: str, now: float) -> bool:
        until = self._negative.get(url)
        if until is None:
            return False
        if until <= now:
            del self._negative[url]
            return False
        return True

    def __len__(self) -> int:
        return len(self._positive)

    def entries(self) -> list[tuple[str, CacheEntry]]:
        """Most recently used first (admin snapshot; does not touch LRU order)."""
        return list(reversed(self._positive.items()))

    def drop_positive(self) -> None:
        """Config change (e.g. signatures now required): re-fetch everything under the new policy."""
        self._positive.clear()


class FetchLog:
    """Bounded per-URL record of the last successful fetch time and the last error (admin view)."""

    def __init__(self, max_entries: int) -> None:
        self._max = max_entries
        self._entries: OrderedDict[str, tuple[float | None, str | None]] = OrderedDict()

    def _set(self, url: str, value: tuple[float | None, str | None]) -> None:
        self._entries[url] = value
        self._entries.move_to_end(url)
        while len(self._entries) > self._max:
            self._entries.popitem(last=False)

    def ok(self, url: str, now: float) -> None:
        self._set(url, (now, None))

    def error(self, url: str, message: str) -> None:
        last_fetch, _ = self._entries.get(url, (None, None))
        self._set(url, (last_fetch, message[:200]))

    def get(self, url: str) -> tuple[float | None, str | None]:
        return self._entries.get(url, (None, None))

    def urls(self) -> list[str]:
        return list(reversed(self._entries))


class FetchThrottle:
    """Fetch concurrency caps + rate buckets; fails fast (no queueing).

    Unseen URLs: global + per-origin in-flight caps and token buckets. Refreshes of previously
    verified URLs (P6): a separate in-flight cap and bucket, untouched by unseen-URL traffic."""

    def __init__(self, clock: Clock) -> None:
        self._clock = clock
        self._inflight: dict[str, int] = {}
        self._total = 0
        self._refreshing: set[str] = set()
        self._refreshing_origins: set[str] = set()
        self._origin_refresh_rate = agentgw_core.RateLimiter(
            ORIGIN_REFRESH_BURST, ORIGIN_REFRESH_PER_S, 10_000
        )
        self._origin_rate = agentgw_core.RateLimiter(ORIGIN_FETCH_BURST, ORIGIN_FETCH_PER_S, 10_000)
        self._global_rate = agentgw_core.RateLimiter(GLOBAL_FETCH_BURST, GLOBAL_FETCH_PER_S, 1)
        self._refresh_rate = agentgw_core.RateLimiter(REFRESH_FETCH_BURST, REFRESH_FETCH_PER_S, 1)

    def try_acquire(self, origin: str) -> str | None:
        """Reserve a slot for an unseen URL; None on success, else the refusal reason."""
        if self._total >= MAX_INFLIGHT_GLOBAL:
            return "global concurrency limit"
        if self._inflight.get(origin, 0) >= MAX_INFLIGHT_PER_ORIGIN:
            return "per-origin concurrency limit"
        now = self._clock()
        if not self._origin_rate.check(origin, now)[0]:
            return "per-origin fetch rate limit"
        if not self._global_rate.check("*", now)[0]:
            return "global fetch rate limit"
        self._inflight[origin] = self._inflight.get(origin, 0) + 1
        self._total += 1
        return None

    def release(self, origin: str) -> None:
        count = self._inflight.get(origin, 0) - 1
        if count <= 0:
            self._inflight.pop(origin, None)
        else:
            self._inflight[origin] = count
        self._total = max(self._total - 1, 0)

    def try_acquire_refresh(self, url: str, origin: str) -> str | None:
        """Reserve a refresh slot for a verified URL: one in flight per URL and per origin,
        a per-origin bucket, then the global refresh cap and bucket."""
        if url in self._refreshing:
            return "refresh already in flight"
        if origin in self._refreshing_origins:
            return "per-origin refresh concurrency limit"
        if len(self._refreshing) >= MAX_INFLIGHT_REFRESH:
            return "refresh concurrency limit"
        now = self._clock()
        if not self._origin_refresh_rate.check(origin, now)[0]:
            return "per-origin refresh rate limit"
        if not self._refresh_rate.check("*", now)[0]:
            return "refresh rate limit"
        self._refreshing.add(url)
        self._refreshing_origins.add(origin)
        return None

    def release_refresh(self, url: str, origin: str) -> None:
        self._refreshing.discard(url)
        self._refreshing_origins.discard(origin)
