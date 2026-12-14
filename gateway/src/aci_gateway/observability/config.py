"""`observability:` config block (restart-only)."""

from __future__ import annotations

import ipaddress

from pydantic import BaseModel, ConfigDict, Field, field_validator

DEFAULT_EVENT_BUFFER = 5_000
DEFAULT_EVENT_RETENTION_DAYS = 90


def parse_bind(bind: str) -> tuple[str, int]:
    """'host:port' or '[v6]:port' -> (host, port); raises ValueError."""
    host, sep, port_text = bind.rpartition(":")
    if not sep or not host or not port_text.isdigit():
        raise ValueError(f"bind must be 'host:port', got {bind!r}")
    if host.startswith("[") and host.endswith("]"):
        host = host[1:-1]
    port = int(port_text)
    if not 0 <= port < 65536:  # 0 = ephemeral (tests)
        raise ValueError(f"bind port out of range: {port}")
    return host, port


def is_loopback(host: str) -> bool:
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


class ObservabilityConfig(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    # Core-only Prometheus listener serving /metrics (off by default), e.g. "127.0.0.1:9102".
    metrics_bind: str | None = None
    event_buffer: int = Field(DEFAULT_EVENT_BUFFER, ge=100, le=1_000_000)
    event_retention_days: int = Field(DEFAULT_EVENT_RETENTION_DAYS, ge=1, le=3650)

    @field_validator("metrics_bind")
    @classmethod
    def _check_bind(cls, v: str | None) -> str | None:
        if v is not None:
            parse_bind(v)
        return v
