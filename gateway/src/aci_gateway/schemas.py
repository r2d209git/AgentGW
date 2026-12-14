"""Tool input_schema hardening (R6 / P4): every object schema is closed unless explicitly opened."""

from __future__ import annotations

from typing import Any

from jsonschema import Draft202012Validator
from jsonschema.exceptions import SchemaError

_SCHEMA_MAPS = ("properties", "patternProperties", "$defs", "definitions", "dependentSchemas")
_SCHEMA_LISTS = ("prefixItems", "allOf", "anyOf", "oneOf")
_SCHEMA_SINGLES = ("items", "additionalItems", "contains", "not", "if", "then", "else",
                   "additionalProperties", "unevaluatedItems", "propertyNames")
_OBJECT_HINTS = ("properties", "patternProperties", "required")
_OPENING_KEYWORDS = ("additionalProperties", "unevaluatedProperties")
# In-place applicators: their branches describe the SAME instance as the parent. When the parent
# closes itself with unevaluatedProperties, closing each branch too would reject the other
# branches' fields, so those branch roots are left open (their nested objects are still closed).
_IN_PLACE = frozenset({"allOf", "anyOf", "oneOf", "if", "then", "else", "dependentSchemas"})


def _is_object_schema(schema: dict[str, Any]) -> bool:
    declared = schema.get("type")
    types = declared if isinstance(declared, list) else [declared]
    return "object" in types or any(k in schema for k in _OBJECT_HINTS)


def _close(node: Any, close_self: bool = True) -> Any:
    """Return a copy of `node` with additionalProperties: false on every object sub-schema."""
    if isinstance(node, list):  # legacy tuple-form "items"
        return [_close(n) for n in node]
    if not isinstance(node, dict):
        return node  # boolean schemas are left alone
    out = dict(node)
    unevaluated = "unevaluatedProperties" in out

    def branch(key: str, sub: Any) -> Any:
        return _close(sub, close_self=not (unevaluated and key in _IN_PLACE))

    for key in _SCHEMA_MAPS:
        if isinstance(out.get(key), dict):
            out[key] = {name: branch(key, sub) for name, sub in out[key].items()}
    for key in _SCHEMA_LISTS:
        if isinstance(out.get(key), list):
            out[key] = [branch(key, sub) for sub in out[key]]
    for key in _SCHEMA_SINGLES:
        if key in out:
            out[key] = branch(key, out[key])
    if close_self and _is_object_schema(out) and not any(k in out for k in _OPENING_KEYWORDS):
        out["additionalProperties"] = False
    return out


def close_input_schema(schema: dict[str, Any]) -> dict[str, Any]:
    """Validate a tool input_schema (draft 2020-12, top-level `type: object`) and close it."""
    if schema.get("type") != "object":
        raise ValueError('input_schema must have top-level "type": "object"')
    closed = _close(schema)
    try:
        Draft202012Validator.check_schema(closed)
    except SchemaError as exc:
        raise ValueError(f"invalid input_schema: {exc.message}") from exc
    return closed
