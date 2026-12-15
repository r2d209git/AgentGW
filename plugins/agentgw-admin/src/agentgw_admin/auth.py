"""Bearer-token auth for the admin API: SHA-256 digests only, constant-time compare, roles,
and a per-IP failure limit (10/min by default, then 429)."""

from __future__ import annotations

import hashlib
import hmac
import math
import time
from collections import OrderedDict, deque
from collections.abc import Callable
from dataclasses import dataclass

from agentgw_admin.config import Role, TokenEntry

MAX_TOKEN_LEN = 512
MAX_TRACKED_IPS = 10_000
WINDOW_S = 60.0
_ROLE_RANK = {"viewer": 1, "editor": 2}


@dataclass(frozen=True)
class Principal:
    name: str
    role: Role

    def allows(self, needed: Role) -> bool:
        return _ROLE_RANK[self.role] >= _ROLE_RANK[needed]


def token_digest(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


class TokenAuth:
    def __init__(self, tokens: tuple[TokenEntry, ...]) -> None:
        self._tokens = tokens

    def authenticate(self, authorization: str | None) -> Principal | None:
        """'Bearer <token>' -> Principal; compares against every digest (no early exit)."""
        if not authorization:
            return None
        scheme, _, token = authorization.partition(" ")
        token = token.strip()
        if scheme.lower() != "bearer" or not token or len(token) > MAX_TOKEN_LEN:
            return None
        digest = token_digest(token).encode()
        found: TokenEntry | None = None
        for entry in self._tokens:
            if hmac.compare_digest(digest, entry.sha256.encode()):
                found = entry
        return Principal(found.name, found.role) if found else None


class FailureLimiter:
    """Sliding one-minute window of auth failures per client IP (bounded memory)."""

    def __init__(self, per_minute: int, clock: Callable[[], float] = time.monotonic) -> None:
        self._limit = per_minute
        self._clock = clock
        self._hits: OrderedDict[str, deque[float]] = OrderedDict()

    def _window(self, ip: str) -> deque[float]:
        now = self._clock()
        hits = self._hits.get(ip)
        if hits is None:
            hits = deque()
            self._hits[ip] = hits
            while len(self._hits) > MAX_TRACKED_IPS:
                self._hits.popitem(last=False)
        self._hits.move_to_end(ip)
        while hits and hits[0] <= now - WINDOW_S:
            hits.popleft()
        return hits

    def retry_after(self, ip: str) -> int | None:
        """Seconds to wait when the IP is over its limit, else None."""
        hits = self._window(ip)
        if len(hits) < self._limit:
            return None
        return max(1, math.ceil(hits[0] + WINDOW_S - self._clock()))

    def record_failure(self, ip: str) -> None:
        self._window(ip).append(self._clock())
