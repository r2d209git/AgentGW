"""Tool policy: default-deny tool map and scope checks."""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from typing import Any

from jsonschema import Draft202012Validator

from aci_gateway.config import ToolConfig
from aci_gateway.jsonrpc import INVALID_PARAMS, RpcError

MAX_SCHEMA_ERRORS = 3


class ToolPolicy:
    def __init__(self, tools: Mapping[str, ToolConfig]) -> None:
        self._tools = dict(tools)
        self._validators = {n: Draft202012Validator(t.input_schema) for n, t in self._tools.items()}

    def get(self, name: str) -> ToolConfig | None:
        return self._tools.get(name)

    def validate_arguments(self, name: str, arguments: dict[str, Any]) -> None:
        """R6: arguments must match the tool's input_schema (closed by default) -> -32602."""
        errs = sorted(self._validators[name].iter_errors(arguments), key=lambda e: list(e.path))
        if errs:
            detail = "; ".join(
                f"{'/'.join(map(str, e.path)) or '(root)'}: {e.validator}" for e in errs[:MAX_SCHEMA_ERRORS]
            )
            raise RpcError(INVALID_PARAMS, f"arguments do not match input_schema ({detail})")

    def visible(self, scopes: frozenset[str]) -> list[tuple[str, ToolConfig]]:
        """Configured tools whose scope is granted by the token."""
        return [(n, t) for n, t in self._tools.items() if t.scope in scopes]

    def list_result(self, scopes: frozenset[str]) -> dict[str, Any]:
        """MCP tools/list result for rest mode, built from config."""
        return {"tools": [tool_descriptor(n, t) for n, t in self.visible(scopes)]}

    def filter_upstream(self, tools: Iterable[Any], scopes: frozenset[str]) -> list[Any]:
        """Keep upstream (mcp mode) tool descriptors that are configured and granted."""
        allowed = {n for n, _ in self.visible(scopes)}
        return [t for t in tools if isinstance(t, dict) and t.get("name") in allowed]


def tool_descriptor(name: str, tool: ToolConfig) -> dict[str, Any]:
    desc: dict[str, Any] = {
        "name": name,
        "description": tool.description,
        "inputSchema": tool.input_schema,
        "annotations": {"readOnlyHint": not tool.mutating},
        "_meta": {"aci/scope": tool.scope},
    }
    if tool.title:
        desc["title"] = tool.title
    return desc
