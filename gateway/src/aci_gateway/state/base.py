"""StateStore protocol and result types (phase-2 contract, see docs/design/gateway-architecture.md)."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from typing import Literal, Protocol, runtime_checkable

from pydantic import BaseModel, ConfigDict, model_validator

Clock = Callable[[], float]
IdemState = Literal["new", "in_flight", "done", "conflict", "quota"]
DEFAULT_MAX_IDEM_KEYS_PER_OWNER = 1000
REASON_MAX_USES = "max_uses"
REASON_MAX_AMOUNT = "max_amount"


class StateStoreError(Exception):
    """Backend failure, or the bounded memory store is full of live entries (fail-closed)."""


class StateConfig(BaseModel):
    """`state:` section of gateway.yaml."""

    model_config = ConfigDict(frozen=True, extra="forbid")
    backend: Literal["memory", "redis"] = "memory"
    redis_url: str | None = None
    key_prefix: str = "aci:"

    @model_validator(mode="after")
    def _redis_needs_url(self) -> StateConfig:
        if self.backend == "redis" and not self.redis_url:
            raise ValueError("state.redis_url is required when state.backend is 'redis'")
        return self


@dataclass(frozen=True)
class StoredResponse:
    status: int
    headers: tuple[tuple[str, str], ...]
    body: bytes


@dataclass(frozen=True)
class IdemResult:
    state: IdemState
    response: StoredResponse | None = None  # set only when state == "done"


@dataclass(frozen=True)
class LimitResult:
    allowed: bool
    used_amount: int  # totals after the call (unchanged when denied)
    used_count: int
    reason: str | None = None  # None | "max_uses" | "max_amount"


@runtime_checkable
class StateStore(Protocol):
    """Shared gateway state. All keys are namespaced with the configured key_prefix."""

    async def rate_limit(
        self, key: str, capacity: float, refill_per_sec: float, cost: float = 1.0
    ) -> tuple[bool, float, float]:
        """Token bucket: (allowed, retry_after_s, remaining). retry_after_s is inf if never."""
        ...

    async def check_and_insert_nonce(self, key: str, ttl_s: int) -> bool:
        """True if the key is new (and is now stored for ttl_s); False on replay."""
        ...

    async def idem_begin(
        self, key: str, fingerprint: str, ttl_s: int, owner: str | None = None,
        max_per_owner: int = DEFAULT_MAX_IDEM_KEYS_PER_OWNER,
    ) -> IdemResult:
        """new (caller owns it; in-flight for ttl_s) | in_flight | done | conflict | quota.
        quota: owner already holds max_per_owner live keys (or the store has no room for it).
        An existing key always resolves to its own state first."""
        ...

    async def idem_complete(self, key: str, response: StoredResponse, ttl_s: int) -> None:
        """Store the final response; the entry now lives ttl_s (independent of the begin ttl)."""
        ...

    async def idem_abort(self, key: str) -> None: ...

    async def consume_limit(
        self, key: str, amount: int, max_amount: int | None, max_uses: int | None, ttl_s: int
    ) -> LimitResult:
        """Atomic check + increment. max_uses is checked before max_amount.
        Key expiry becomes max(existing ttl, ttl_s)."""
        ...

    async def release_limit(self, key: str, amount: int) -> None:
        """Undo one consume_limit (non-final upstream failure): used_amount -= amount,
        used_count -= 1, floored at 0. No-op if the key does not exist."""
        ...

    async def aclose(self) -> None: ...


def limit_decision(
    used_amount: int, used_count: int, amount: int, max_amount: int | None, max_uses: int | None
) -> LimitResult:
    """Pure limit check shared by the memory backend (the Redis Lua script mirrors it)."""
    if max_uses is not None and used_count + 1 > max_uses:
        return LimitResult(False, used_amount, used_count, REASON_MAX_USES)
    if max_amount is not None and used_amount + amount > max_amount:
        return LimitResult(False, used_amount, used_count, REASON_MAX_AMOUNT)
    return LimitResult(True, used_amount + amount, used_count + 1, None)


NONCE_CAPACITY_FLOOR = 100_000
NONCE_CAPACITY_CEILING = 5_000_000  # ~16 B hash + bookkeeping per entry keeps memory bounded


def nonce_capacity(rpm_per_agent: int, agent_count: int, ttl_s: int) -> int:
    """Nonce-cache size so every agent can use its full RPM budget for a whole TTL window (R8).

    Assumes the per-agent rate limit runs BEFORE nonce insertion, so one agent can insert at most
    burst (rpm) + rpm * ttl/60 nonces per window."""
    per_agent = rpm_per_agent + (rpm_per_agent * ttl_s + 59) // 60
    wanted = per_agent * max(agent_count, 1)
    return max(NONCE_CAPACITY_FLOOR, min(wanted, NONCE_CAPACITY_CEILING))
