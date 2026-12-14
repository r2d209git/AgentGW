"""Minimal JSON-RPC 2.0 message handling for MCP (single messages only)."""

from __future__ import annotations

import json
import math
from dataclasses import dataclass, field
from typing import Any

from aci_gateway import errors

PARSE_ERROR = -32700
INVALID_REQUEST = -32600
METHOD_NOT_FOUND = -32601
INVALID_PARAMS = -32602
INTERNAL_ERROR = -32603


@dataclass(frozen=True)
class RpcMessage:
    method: str
    id: str | int | None
    params: dict[str, Any] = field(default_factory=dict)
    raw: dict[str, Any] = field(default_factory=dict)

    @property
    def is_notification(self) -> bool:
        return "id" not in self.raw


class _NonStandardJson(ValueError):
    pass


def _reject_constant(token: str) -> float:
    raise _NonStandardJson(f"non-standard JSON constant {token}")


def _finite_float(text: str) -> float:
    value = float(text)
    if not math.isfinite(value):
        raise _NonStandardJson("number out of range")
    return value


MAX_SAFE_INTEGER = 2**53 - 1  # I-JSON (RFC 7493): larger integers are not exact under JCS


def _bounded_int(text: str) -> int:
    value = int(text)
    if abs(value) > MAX_SAFE_INTEGER:  # P7: JCS would fold them -> fingerprint collisions
        raise _NonStandardJson("integer outside the I-JSON safe range")
    return value


def strict_loads(body: bytes) -> object:
    """RFC 8259 strict parsing: no NaN/Infinity, no overflowing numbers, no lone surrogates.

    Everything accepted here can be canonicalized (JCS) and re-encoded as UTF-8, so receipts
    and idempotency fingerprints can always be computed before any upstream side effect.
    """
    doc = json.loads(body, parse_constant=_reject_constant, parse_float=_finite_float,
                     parse_int=_bounded_int)
    json.dumps(doc, ensure_ascii=False).encode("utf-8")  # lone surrogates -> UnicodeEncodeError
    return doc


def parse_message(body: bytes) -> RpcMessage:
    """Parse one JSON-RPC request/notification; batches and malformed input -> 400."""
    try:
        doc = strict_loads(body)
    except (ValueError, UnicodeError, RecursionError, OverflowError) as exc:
        raise errors.bad_request("body is not valid JSON") from exc
    if isinstance(doc, list):
        raise errors.bad_request("JSON-RPC batches are not supported")
    if not isinstance(doc, dict) or doc.get("jsonrpc") != "2.0":
        raise errors.bad_request("not a JSON-RPC 2.0 message")
    method = doc.get("method")
    if not isinstance(method, str) or not method:
        raise errors.bad_request("JSON-RPC message has no method")
    msg_id = doc.get("id")
    if msg_id is not None and not isinstance(msg_id, str | int):
        raise errors.bad_request("JSON-RPC id must be a string or integer")
    params = doc.get("params", {})
    if not isinstance(params, dict):
        raise errors.bad_request("JSON-RPC params must be an object")
    return RpcMessage(method=method, id=msg_id, params=params, raw=doc)


def rpc_result(msg_id: str | int | None, result: dict[str, Any]) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": msg_id, "result": result}


def rpc_error(msg_id: str | int | None, code: int, message: str) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": msg_id, "error": {"code": code, "message": message}}


class RpcError(Exception):
    """JSON-RPC level error returned in a 200 response."""

    def __init__(self, code: int, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message
