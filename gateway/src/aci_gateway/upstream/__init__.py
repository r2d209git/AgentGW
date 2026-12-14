"""Upstream adapters (rest: gateway is the MCP server; mcp: forward to an MCP server)."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True)
class CallContext:
    """Authenticated caller, propagated to the upstream as internal identity headers."""

    user: str
    agent: str
    scopes: frozenset[str]
    request_id: str
    idempotency_key: str | None = None  # P1: hex sha256(agent, user, key), forwarded upstream

    def identity_headers(self) -> dict[str, str]:
        headers = {
            "X-ACI-User": self.user,
            "X-ACI-Agent": self.agent,
            "X-ACI-Scopes": " ".join(sorted(self.scopes)),
            "X-ACI-Request-Id": self.request_id,
        }
        if self.idempotency_key is not None:
            headers["Idempotency-Key"] = f'"{self.idempotency_key}"'  # RFC 8941 sf-string
        return headers


@dataclass(frozen=True)
class ToolOutcome:
    """MCP tools/call result plus what the gateway needs for metering/receipts."""

    result: dict[str, Any]

    @property
    def is_error(self) -> bool:
        return bool(self.result.get("isError"))

    @property
    def structured(self) -> Any:
        return self.result.get("structuredContent")
