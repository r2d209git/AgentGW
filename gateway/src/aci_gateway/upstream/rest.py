"""REST upstream: the gateway is the MCP server and maps tools to REST calls."""

from __future__ import annotations

import json
import re
from collections.abc import Iterable
from typing import Any
from urllib.parse import quote

import httpx

from aci_gateway import errors
from aci_gateway.config import RestUpstream, ToolConfig
from aci_gateway.jsonrpc import INVALID_PARAMS, RpcError
from aci_gateway.rest_path import UnsafeUpstreamUrl, join_upstream_url
from aci_gateway.upstream import CallContext, ToolOutcome
from aci_gateway.upstream.http import BoundedResponse, bounded_request

_PATH_PARAM = re.compile(r"\{([A-Za-z_][A-Za-z0-9_]*)\}")
_QUERY_METHODS = ("GET", "DELETE")


def fill_path(template: str, arguments: dict[str, Any]) -> tuple[str, dict[str, Any]]:
    """Substitute {param} from arguments; returns (path, remaining_arguments)."""
    remaining = dict(arguments)

    def _sub(match: re.Match[str]) -> str:
        name = match.group(1)
        if name not in remaining or remaining[name] is None:
            raise RpcError(INVALID_PARAMS, f"missing required argument {name!r}")
        value = str(remaining.pop(name))
        if value in ("", ".", ".."):
            raise RpcError(INVALID_PARAMS, f"invalid value for argument {name!r}")
        return quote(value, safe="")

    return _PATH_PARAM.sub(_sub, template), remaining


def _query_value(value: Any) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, dict | list):
        return json.dumps(value, ensure_ascii=False, separators=(",", ":"))
    return str(value)


def to_query(arguments: dict[str, Any]) -> list[tuple[str, str]]:
    return [(k, _query_value(v)) for k, v in arguments.items() if v is not None]


def _parse_body(resp: BoundedResponse) -> Any:
    if not resp.body:
        return {}
    try:
        return json.loads(resp.body)
    except RecursionError as exc:  # N1: deeply nested body is malformed, not plain text
        raise errors.upstream_unknown("upstream returned malformed JSON") from exc
    except ValueError:
        return {"text": resp.body.decode("utf-8", errors="replace")}


def to_mcp_result(data: Any, *, is_error: bool) -> dict[str, Any]:
    text = json.dumps(data, ensure_ascii=False)
    structured = data if isinstance(data, dict) else {"result": data}
    result: dict[str, Any] = {
        "content": [{"type": "text", "text": text}],
        "structuredContent": structured,
    }
    if is_error:
        result["isError"] = True
    return result


class RestUpstreamClient:
    def __init__(
        self, cfg: RestUpstream, client: httpx.AsyncClient, billable_status: Iterable[int]
    ) -> None:
        self._base = httpx.URL(cfg.base_url)
        self._timeout = cfg.timeout_s
        self._max_bytes = cfg.max_response_bytes
        self._billable = frozenset(billable_status)
        self._client = client

    async def call_tool(
        self, tool: ToolConfig, arguments: dict[str, Any], ctx: CallContext
    ) -> ToolOutcome:
        assert tool.rest is not None
        path, remaining = fill_path(tool.rest.path, arguments)
        method = tool.rest.method
        kwargs: dict[str, Any] = {"headers": ctx.identity_headers()}
        if method in _QUERY_METHODS:
            kwargs["params"] = to_query(remaining)
        else:
            kwargs["json"] = remaining
        try:
            url = join_upstream_url(self._base, path)  # A1: same scheme/host/port as base_url
        except UnsafeUpstreamUrl as exc:
            raise errors.upstream_error(f"refused upstream URL: {exc}") from exc  # nothing sent
        resp = await bounded_request(self._client, method, url,
                                     max_bytes=self._max_bytes, deadline_s=self._timeout, **kwargs)
        # R9: only agent-caused input errors (configurable) are tool errors; the rest
        # (5xx, 401/403 misconfiguration, 429 overload, ...) are the service's fault.
        if resp.status_code >= 500:  # P1: the service may have committed before failing
            raise errors.upstream_unknown(f"upstream returned HTTP {resp.status_code}")
        if resp.status_code >= 400 and resp.status_code not in self._billable:
            raise errors.upstream_error(f"upstream returned HTTP {resp.status_code}")
        data = _parse_body(resp)
        return ToolOutcome(to_mcp_result(data, is_error=resp.status_code >= 400))
