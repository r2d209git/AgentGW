"""Single-process guard for the memory backend (recheck N5).

The memory StateStore is per process. An exclusive, non-blocking `fcntl.flock` on
`<metering.db_path>.memory.lock` makes a second process (uvicorn/gunicorn worker, second instance)
refuse to start instead of silently splitting rate limits, idempotency and replay protection.
"""

from __future__ import annotations

import fcntl
import os
from pathlib import Path
from typing import TYPE_CHECKING

from aci_gateway.state.base import StateStoreError

if TYPE_CHECKING:
    from aci_gateway.config import GatewayConfig

LOCK_SUFFIX = ".memory.lock"


def memory_lock_path(cfg: GatewayConfig) -> Path | None:
    """Lock file for the memory backend; None when no lock applies."""
    if cfg.state.backend != "memory" or getattr(cfg.dev, "allow_memory_multiworker", False):
        return None
    if cfg.metering.db_path == ":memory:":
        return None
    db = cfg.resolve_path(cfg.metering.db_path)
    return db.with_name(db.name + LOCK_SUFFIX)


class ProcessLock:
    """Exclusive advisory lock held for the store's lifetime (released by close / process exit)."""

    def __init__(self, path: Path) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        fd = os.open(path, os.O_RDWR | os.O_CREAT, 0o600)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            os.close(fd)
            raise StateStoreError(
                f"state.backend 'memory' is already used by another process ({path} is locked). "
                "The memory backend supports exactly one process: use state.backend: redis for "
                "several workers/instances, or dev.allow_memory_multiworker: true (testing only)."
            ) from None
        self._fd: int | None = fd
        os.ftruncate(fd, 0)
        os.write(fd, f"{os.getpid()}\n".encode("ascii"))

    def close(self) -> None:
        if self._fd is not None:
            fcntl.flock(self._fd, fcntl.LOCK_UN)
            os.close(self._fd)
            self._fd = None
