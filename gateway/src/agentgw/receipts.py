"""Signed receipts (JWS, EdDSA, typ aci-receipt+jwt) with a per-instance hash chain."""

from __future__ import annotations

import json
import uuid
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

import agentgw_core

from agentgw.config import AmountConfig, ToolConfig
from agentgw.jsonrpc import INVALID_PARAMS, RpcError
from agentgw.storage import Database, ReceiptRow

RECEIPT_TYP = "aci-receipt+jwt"
_MISSING = object()


def resolve_pointer(doc: Any, pointer: str) -> Any:
    """RFC 6901 JSON Pointer lookup; returns _MISSING when the path does not exist."""
    if pointer == "":
        return doc
    if not pointer.startswith("/"):
        return _MISSING
    node = doc
    for raw in pointer[1:].split("/"):
        token = raw.replace("~1", "/").replace("~0", "~")
        if isinstance(node, dict) and token in node:
            node = node[token]
        elif isinstance(node, list) and token.isdigit() and int(token) < len(node):
            node = node[int(token)]
        else:
            return _MISSING
    return node


def extract_amount(cfg: AmountConfig | None, arguments: dict[str, Any]) -> dict[str, Any] | None:
    if cfg is None:
        return None
    value = resolve_pointer(arguments, cfg.value)
    if value is _MISSING:
        return None
    currency = cfg.currency_const
    if cfg.currency is not None:
        found = resolve_pointer(arguments, cfg.currency)
        currency = found if isinstance(found, str) else currency
    return {"currency": currency, "value": value}


def extract_result(tool: ToolConfig, structured: Any) -> Any:
    if tool.result is not None:
        found = resolve_pointer(structured, tool.result)
        if found is not _MISSING:
            return found
    return "ok"


def args_sha256(arguments: dict[str, Any]) -> str:
    """sha256 hex of the RFC 8785 (JCS) form; non-canonicalizable input -> invalid params."""
    try:
        canonical = agentgw_core.canonical_json(json.dumps(arguments, ensure_ascii=False))
    except (agentgw_core.AciCoreError, ValueError) as exc:
        raise RpcError(INVALID_PARAMS, "arguments cannot be canonicalized (JCS)") from exc
    return agentgw_core.sha256_hex(canonical.encode("utf-8"))


@dataclass(frozen=True)
class ReceiptInput:
    user: str
    agent: str
    delegation: list[str]
    tool_name: str
    tool: ToolConfig
    arguments: dict[str, Any]
    structured_result: Any
    price_krw: int
    idempotency_key: str | None = None
    approval: dict[str, Any] | None = None
    denied_reason: str | None = None  # set -> result "denied" + reason (no upstream call made)


class ReceiptIssuer:
    def __init__(
        self, private_jwk_json: str, issuer: str, db: Database, clock: Callable[[], float]
    ) -> None:
        self._key = private_jwk_json
        self._public = agentgw_core.public_jwk(private_jwk_json)
        self._issuer = issuer
        self._db = db
        self._clock = clock

    def public_jwks(self) -> dict[str, Any]:
        return {"keys": [json.loads(self._public)]}

    def _payload(self, inp: ReceiptInput, rid: str, iat: int, prev: str | None) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "rid": rid,
            "iss": self._issuer,
            "iat": iat,
            "user": inp.user,
            "agent": inp.agent,
            "delegation": inp.delegation,
            "tool": inp.tool_name,
            "args_sha256": args_sha256(inp.arguments),
            "result": "denied" if inp.denied_reason else extract_result(
                inp.tool, inp.structured_result),
            "billing": {"unit": "tool_call", "price_krw": inp.price_krw},
            "idempotency_key": inp.idempotency_key,
            "approval": inp.approval,
            "prev": prev,
        }
        if inp.denied_reason:
            payload["reason"] = inp.denied_reason
        amount = extract_amount(inp.tool.amount, inp.arguments)
        if amount is not None:
            payload["amount"] = amount
        return payload

    async def issue(self, inp: ReceiptInput) -> str:
        """Sign a receipt chained to the previous one; returns the compact JWS.

        `build` runs on the storage writer thread under the chain lock (CPU-only work).
        """

        def build(last: str | None) -> ReceiptRow:
            prev = agentgw_core.sha256_b64url(last.encode("ascii")) if last else None
            rid = f"rcpt_{uuid.uuid4().hex}"
            iat = int(self._clock())
            payload = self._payload(inp, rid, iat, prev)
            body = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
            return ReceiptRow(rid, iat, agentgw_core.jws_sign(body, self._key, RECEIPT_TYP), prev)

        row = await self._db.append_receipt(build)
        return row.jws
