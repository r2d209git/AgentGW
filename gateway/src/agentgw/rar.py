"""RFC 9396 Rich Authorization Requests: spending limits for tools with an amount."""

from __future__ import annotations

import json
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime
from typing import Any

import agentgw_core

from agentgw.config import ToolConfig
from agentgw.jsonrpc import INVALID_PARAMS, RpcError
from agentgw.state import StateStore

RAR_TYPE = "aci_purchase"
KEY_TTL_SLACK_S = 60


@dataclass(frozen=True)
class Amount:
    currency: str | None
    value: int

    def as_dict(self) -> dict[str, Any]:
        return {"currency": self.currency, "value": self.value}


@dataclass(frozen=True)
class Grant:
    """One matching authorization_details entry; its usage counter is keyed by the grant."""

    index: int
    max_value: int
    currency: str | None
    max_uses: int | None
    detail: Mapping[str, Any] | None = None
    valid_until: float | None = None


@dataclass(frozen=True)
class Consumption:
    key: str
    amount: int
    remaining: dict[str, Any]


class LimitDenied(Exception):
    def __init__(self, reason: str, remaining: dict[str, Any] | None = None) -> None:
        super().__init__(reason)
        self.reason = reason
        self.remaining = remaining


def to_amount(raw: dict[str, Any] | None) -> Amount | None:
    """Validate the amount extracted from tool arguments (R6: non-negative number, counted in
    integral minor units, so 30000.0 is accepted and 12.5 is rejected)."""
    if raw is None:
        return None
    value = raw.get("value")
    if isinstance(value, float) and value.is_integer():
        value = int(value)
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise RpcError(INVALID_PARAMS, "amount must be a non-negative whole number")
    currency = raw.get("currency")
    return Amount(currency if isinstance(currency, str) else None, value)


_INVALID_UNTIL = float("-inf")


def _valid_until(detail: dict[str, Any]) -> float | None:
    """Expiry timestamp, None when unbounded, -inf when malformed (never valid)."""
    raw = detail.get("valid_until")
    if raw is None:
        return None
    try:
        until = datetime.fromisoformat(str(raw))
    except ValueError:
        return _INVALID_UNTIL
    return until.timestamp() if until.tzinfo is not None else _INVALID_UNTIL


def _detail_grant(
    index: int, detail: Any, *, amount: Amount, tool: ToolConfig, operator: str, now: float
) -> Grant | None:
    if not isinstance(detail, dict) or detail.get("type") != RAR_TYPE:
        return None
    actions = detail.get("actions")
    if tool.action is not None and isinstance(actions, list) and tool.action not in actions:
        return None
    merchant = detail.get("merchant")
    if merchant is not None and merchant != operator:
        return None
    max_amount = detail.get("max_amount")
    if not isinstance(max_amount, dict):
        return None
    max_value = max_amount.get("value")
    if isinstance(max_value, bool) or not isinstance(max_value, int):
        return None
    currency = max_amount.get("currency")
    if currency is not None and amount.currency is not None and currency != amount.currency:
        return None
    until = _valid_until(detail)
    if until is not None and now >= until:
        return None
    max_uses = detail.get("max_uses")
    max_uses = max_uses if isinstance(max_uses, int) and not isinstance(max_uses, bool) else None
    return Grant(index, max_value, currency, max_uses, detail, until)


def select_grant(
    details: Any, *, amount: Amount, tool: ToolConfig, operator: str, now: float
) -> Grant:
    """Static checks (type, action, merchant, currency, validity, per-call amount)."""
    if not isinstance(details, list):
        raise LimitDenied("token has no authorization_details for this purchase")
    candidates = [
        g for i, d in enumerate(details)
        if (g := _detail_grant(i, d, amount=amount, tool=tool, operator=operator, now=now))
    ]
    if not candidates:
        raise LimitDenied("no matching authorization_details (type/merchant/currency/validity)")
    for grant in candidates:
        if amount.value <= grant.max_value:
            return grant
    best = max(candidates, key=lambda g: g.max_value)
    raise LimitDenied("amount exceeds max_amount",
                      {"amount": best.max_value, "currency": best.currency, "uses": None})


def _remaining(grant: Grant, used_amount: int, used_count: int) -> dict[str, Any]:
    uses = None if grant.max_uses is None else max(grant.max_uses - used_count, 0)
    return {"amount": max(grant.max_value - used_amount, 0), "currency": grant.currency,
            "uses": uses}


def grant_key(claims: Mapping[str, Any], agent: str, grant: Grant) -> str:
    """P5: a usage key that survives token refresh. The AS `grant_id` claim identifies the grant
    when present; otherwise (issuer, subject, client/agent, detail) does. The detail is always
    part of the key so separate authorization_details entries never share a counter."""
    grant_id = claims.get("grant_id")
    if isinstance(grant_id, str) and grant_id:
        parts: list[Any] = ["grant_id", claims.get("iss"), grant_id, grant.detail]
    else:
        client = claims.get("client_id") or claims.get("azp") or agent
        parts = ["sub", claims.get("iss"), claims.get("sub"), client, grant.detail]
    try:
        canonical = agentgw_core.canonical_json(json.dumps(parts, ensure_ascii=False))
    except (ValueError, agentgw_core.AciCoreError) as exc:
        raise LimitDenied("authorization_details cannot be canonicalized") from exc
    return agentgw_core.sha256_hex(canonical.encode("utf-8"))


def usage_ttl(grant: Grant, now: float, default_ttl_s: int) -> int:
    """P5: keep the counter until the grant expires (valid_until), else a configured period."""
    if grant.valid_until is not None:
        return max(int(grant.valid_until - now), 1)
    return default_ttl_s


async def consume(
    store: StateStore, *, key: str, grant: Grant, amount: Amount, ttl_s: int
) -> Consumption:
    """Atomically count this use against the grant (after step-up, before upstream)."""
    key = f"rar:{key}"
    result = await store.consume_limit(
        key, amount.value, grant.max_value, grant.max_uses, max(ttl_s, 1) + KEY_TTL_SLACK_S
    )
    if not result.allowed:
        reason = f"limit exhausted ({result.reason})" if result.reason else "limit exhausted"
        raise LimitDenied(reason, _remaining(grant, result.used_amount, result.used_count))
    return Consumption(key, amount.value, _remaining(grant, result.used_amount, result.used_count))


async def release(store: StateStore, consumption: Consumption | None) -> None:
    """Give back a consumption when the call did not complete (non-final upstream failure)."""
    if consumption is not None:
        await store.release_limit(consumption.key, consumption.amount)
