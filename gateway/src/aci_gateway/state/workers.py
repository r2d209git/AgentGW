"""Startup guard: the memory backend is per-process, so it must not run with several workers (P11)."""

from __future__ import annotations

import os
from collections.abc import Mapping
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from aci_gateway.config import GatewayConfig

WORKERS_ENV = "WEB_CONCURRENCY"  # also read by uvicorn as the default for --workers


def configured_workers(workers: int | None = None, env: Mapping[str, str] | None = None) -> int:
    """Explicit worker count, else $WEB_CONCURRENCY, else 1."""
    if workers is not None:
        return workers
    raw = (os.environ if env is None else env).get(WORKERS_ENV, "").strip()
    if not raw:
        return 1
    try:
        return int(raw)
    except ValueError as exc:
        raise ValueError(f"${WORKERS_ENV} must be an integer, got {raw!r}") from exc


def _check_listeners(cfg: GatewayConfig, n: int) -> None:
    """Phase 4: plugins and the core metrics listener bind an extra port in every worker."""
    if getattr(cfg, "plugins", None):
        raise ValueError(f"plugins run an extra listener; use a single worker (got {n} workers)")
    observability = getattr(cfg, "observability", None)
    if getattr(observability, "metrics_bind", None):
        raise ValueError("observability.metrics_bind runs an extra listener; use a single worker "
                         f"(got {n} workers)")


def check_worker_safety(
    cfg: GatewayConfig, workers: int | None = None, env: Mapping[str, str] | None = None
) -> None:
    """Refuse to start `state.backend: memory` with more than one worker.

    With per-process state, idempotency keys, RAR usage, signature nonces and DPoP jti would be
    tracked per worker: duplicate execution, N x spending limits and replay would all pass."""
    n = configured_workers(workers, env)
    if n <= 1:
        return
    _check_listeners(cfg, n)
    if cfg.state.backend != "memory":
        return
    if getattr(cfg.dev, "allow_memory_multiworker", False):
        return
    raise ValueError(
        f"state.backend 'memory' cannot be used with {n} workers: rate limits, idempotency, "
        "RAR usage and replay protection would not be shared between processes. "
        "Use state.backend: redis, run a single worker, or set dev.allow_memory_multiworker: true "
        "(testing only)."
    )
