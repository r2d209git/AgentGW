"""`plugins.admin` block of gateway.yaml."""

from __future__ import annotations

from typing import Literal

from aci_gateway.plugin import TLSConfig
from pydantic import BaseModel, ConfigDict, Field, field_validator

Role = Literal["viewer", "editor"]
DEFAULT_BIND = "127.0.0.1:9101"


class TokenEntry(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")
    name: str = Field(min_length=1, max_length=64, pattern=r"^[A-Za-z0-9._@-]+$")
    role: Role
    sha256: str = Field(pattern=r"^[0-9a-f]{64}$")  # hex digest of the bearer token

    @field_validator("sha256", mode="before")
    @classmethod
    def _lower(cls, v: object) -> object:
        return v.lower() if isinstance(v, str) else v


class AdminConfig(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")
    bind: str = DEFAULT_BIND
    tokens: tuple[TokenEntry, ...] = Field(min_length=1)
    tls: TLSConfig | None = None
    failures_per_minute: int = Field(default=10, gt=0)  # per client IP, then 429
    max_body_bytes: int = Field(default=1024 * 1024, gt=0)

    @field_validator("tokens")
    @classmethod
    def _unique(cls, v: tuple[TokenEntry, ...]) -> tuple[TokenEntry, ...]:
        names = [t.name for t in v]
        if len(set(names)) != len(names):
            raise ValueError("token names must be unique")
        if len({t.sha256 for t in v}) != len(v):
            raise ValueError("token digests must be unique")
        return v
