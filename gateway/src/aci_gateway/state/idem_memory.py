"""In-memory idempotency table with per-owner quotas (review P2, recheck N3).

- Each owner holds at most `max_per_owner` live keys -> "quota".
- When the global table is full, only entries whose stored response is a 4xx (request rejected,
  no side effect) may be evicted, oldest first, and only for a requester below fair share.
  Success (2xx), outcome-unknown (5xx) and in-flight entries are NEVER evicted: losing them would
  let a retry with the same key re-execute. Otherwise the requester gets "quota" (fail closed).
- Expiry is incremental (min-heap of expiry times), so a full table costs O(log n) per call.
"""

from __future__ import annotations

import heapq
from collections import OrderedDict
from dataclasses import dataclass, replace

from aci_gateway.state.base import IdemResult, StateStoreError, StoredResponse

NO_OWNER = ""  # entries created without an owner (not quota-limited, still globally bounded)
HEAP_COMPACT_FACTOR = 4  # rebuild the heap when stale items outnumber live entries this much


def is_evictable(response: StoredResponse | None) -> bool:
    """Only rejected requests (4xx: denied, limit, validation) are safe to forget."""
    return response is not None and 400 <= response.status < 500


@dataclass(frozen=True)
class IdemEntry:
    fingerprint: str
    response: StoredResponse | None
    expires_at: float
    owner: str


class IdemTable:
    def __init__(self, max_entries: int) -> None:
        if max_entries < 1:
            raise ValueError("max_entries must be >= 1")
        self._max = max_entries
        self._data: dict[str, IdemEntry] = {}
        self._by_owner: dict[str, set[str]] = {}
        self._evictable: OrderedDict[str, None] = OrderedDict()  # 4xx done entries, oldest first
        self._heap: list[tuple[float, str]] = []  # (expires_at, key); stale items skipped lazily

    def __len__(self) -> int:
        return len(self._data)

    def owner_count(self, owner: str) -> int:
        return len(self._by_owner.get(owner, ()))

    # --- bookkeeping --------------------------------------------------------------------------

    def _set(self, key: str, entry: IdemEntry) -> None:
        self._data[key] = entry
        self._by_owner.setdefault(entry.owner, set()).add(key)
        if is_evictable(entry.response):
            self._evictable[key] = None
        else:
            self._evictable.pop(key, None)
        heapq.heappush(self._heap, (entry.expires_at, key))
        if len(self._heap) > HEAP_COMPACT_FACTOR * max(len(self._data), 16):
            self._heap = [(e.expires_at, k) for k, e in self._data.items()]
            heapq.heapify(self._heap)

    def _remove(self, key: str) -> None:
        entry = self._data.pop(key, None)
        if entry is None:
            return
        self._evictable.pop(key, None)
        keys = self._by_owner.get(entry.owner)
        if keys is not None:
            keys.discard(key)
            if not keys:
                del self._by_owner[entry.owner]

    def _expire(self, now: float) -> None:
        while self._heap and self._heap[0][0] <= now:
            expires_at, key = heapq.heappop(self._heap)
            entry = self._data.get(key)
            if entry is not None and entry.expires_at == expires_at:
                self._remove(key)

    def _has_room(self, requester: str) -> bool:
        if len(self._data) < self._max:
            return True
        if not self._evictable:
            return False
        fair_share = self._max / max(len(self._by_owner), 1)
        if self.owner_count(requester) >= fair_share:
            return False
        oldest = next(iter(self._evictable))
        self._remove(oldest)
        return True

    # --- operations ---------------------------------------------------------------------------

    def begin(
        self, key: str, fingerprint: str, expires_at: float, owner: str | None,
        max_per_owner: int, now: float,
    ) -> IdemResult:
        self._expire(now)
        entry = self._data.get(key)
        if entry is not None:
            if entry.fingerprint != fingerprint:
                return IdemResult("conflict")
            if entry.response is None:
                return IdemResult("in_flight")
            return IdemResult("done", entry.response)
        who = NO_OWNER if owner is None else owner
        if owner is not None and self.owner_count(who) >= max_per_owner:
            return IdemResult("quota")
        if not self._has_room(who):
            return IdemResult("quota")
        self._set(key, IdemEntry(fingerprint, None, expires_at, who))
        return IdemResult("new")

    def complete(self, key: str, response: StoredResponse, expires_at: float, now: float) -> None:
        self._expire(now)
        entry = self._data.get(key)
        if entry is not None:
            self._set(key, replace(entry, response=response, expires_at=expires_at))
            return
        # Lost in-flight entry: store fail-closed (empty fingerprint -> later begin = "conflict").
        if not self._has_room(NO_OWNER):
            raise StateStoreError("idempotency store is full")
        self._set(key, IdemEntry("", response, expires_at, NO_OWNER))

    def abort(self, key: str, now: float) -> None:
        self._expire(now)
        entry = self._data.get(key)
        if entry is not None and entry.response is None:
            self._remove(key)
