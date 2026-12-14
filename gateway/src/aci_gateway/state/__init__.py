"""Shared gateway state (rate limits, nonces, idempotency, RAR limits): memory or Redis backend."""

from __future__ import annotations

import time
from pathlib import Path
from typing import TYPE_CHECKING, Any

from aci_gateway.state.base import (
    DEFAULT_MAX_IDEM_KEYS_PER_OWNER,
    Clock,
    IdemResult,
    LimitResult,
    StateConfig,
    StateStore,
    StateStoreError,
    StoredResponse,
    nonce_capacity,
)
from aci_gateway.state.lock import memory_lock_path
from aci_gateway.state.memory import MemoryStateStore
from aci_gateway.state.workers import check_worker_safety

if TYPE_CHECKING:
    from aci_gateway.state.redis import RedisStateStore

__all__ = [
    "DEFAULT_MAX_IDEM_KEYS_PER_OWNER",
    "IdemResult",
    "LimitResult",
    "MemoryStateStore",
    "RedisStateStore",
    "StateConfig",
    "StateStore",
    "StateStoreError",
    "StoredResponse",
    "build_state_store",
    "check_worker_safety",
    "memory_lock_path",
    "nonce_capacity",
]


def __getattr__(name: str) -> Any:
    # RedisStateStore is imported lazily: the `redis` package is an optional extra.
    if name == "RedisStateStore":
        from aci_gateway.state.redis import RedisStateStore

        return RedisStateStore
    raise AttributeError(name)


def build_state_store(
    cfg: StateConfig, clock: Clock | None = None, *, max_nonces: int | None = None,
    lock_path: Path | None = None,
) -> StateStore:
    """Construct the configured backend. The caller owns it and must `await store.aclose()`.

    max_nonces sizes the memory nonce cache (see nonce_capacity); Redis ignores it (TTL-bounded).
    lock_path (see memory_lock_path): the memory backend takes an exclusive process lock there and
    raises StateStoreError if another process holds it; Redis ignores it."""
    clock = clock or time.time
    if cfg.backend == "redis":
        from aci_gateway.state.redis import RedisStateStore

        assert cfg.redis_url is not None  # enforced by StateConfig validation
        return RedisStateStore.from_url(cfg.redis_url, key_prefix=cfg.key_prefix, clock=clock)
    if max_nonces is None:
        return MemoryStateStore(key_prefix=cfg.key_prefix, clock=clock, lock_path=lock_path)
    return MemoryStateStore(
        key_prefix=cfg.key_prefix, clock=clock, max_nonces=max_nonces, lock_path=lock_path
    )
