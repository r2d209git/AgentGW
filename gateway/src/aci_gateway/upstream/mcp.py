"""MCP upstream: forward JSON-RPC to an existing MCP server (JSON or SSE responses)."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any

import httpx

from aci_gateway import errors
from aci_gateway.config import McpUpstream
from aci_gateway.upstream import CallContext
from aci_gateway.upstream.http import BoundedResponse, SseScanner, bounded_request

PASSTHROUGH_REQUEST_HEADERS = ("mcp-session-id", "mcp-protocol-version", "last-event-id")
PASSTHROUGH_RESPONSE_HEADERS = ("mcp-session-id",)
ACCEPT = "application/json, text/event-stream"


@dataclass(frozen=True)
class McpReply:
    message: dict[str, Any] | None  # None for 202 Accepted (notifications)
    headers: dict[str, str] = field(default_factory=dict)


def parse_sse_messages(text: str) -> list[dict[str, Any]]:
    """Collect JSON objects carried in SSE `data:` fields (one per event)."""
    messages: list[dict[str, Any]] = []
    data_lines: list[str] = []
    for line in [*text.splitlines(), ""]:
        if line == "":
            if data_lines:
                try:
                    doc = json.loads("\n".join(data_lines))
                except (ValueError, RecursionError):  # N1: malformed -> no response found
                    doc = None
                if isinstance(doc, dict):
                    messages.append(doc)
                data_lines = []
        elif line.startswith("data:"):
            data_lines.append(line[5:].removeprefix(" "))
    return messages


def pick_response(messages: list[dict[str, Any]], msg_id: Any) -> dict[str, Any]:
    for msg in messages:
        if msg.get("id") == msg_id and ("result" in msg or "error" in msg):
            return msg
    raise errors.upstream_unknown("upstream SSE stream carried no response for the request")


class McpUpstreamClient:
    def __init__(self, cfg: McpUpstream, client: httpx.AsyncClient) -> None:
        self._url = cfg.url
        self._timeout = cfg.timeout_s
        self._max_bytes = cfg.max_response_bytes
        self._client = client

    async def forward(
        self, message: dict[str, Any], ctx: CallContext, incoming: dict[str, str]
    ) -> McpReply:
        headers = {"Accept": ACCEPT, "Content-Type": "application/json", **ctx.identity_headers()}
        headers.update({k: v for k, v in incoming.items() if k in PASSTHROUGH_REQUEST_HEADERS})
        has_id = "id" in message
        resp = await bounded_request(
            self._client, "POST", self._url, max_bytes=self._max_bytes, deadline_s=self._timeout,
            scanner=SseScanner(message.get("id")) if has_id else None,
            content=json.dumps(message), headers=headers,
        )
        out_headers = {
            k: resp.headers[k] for k in PASSTHROUGH_RESPONSE_HEADERS if k in resp.headers
        }
        if resp.status_code >= 500:
            raise errors.upstream_unknown(f"upstream returned HTTP {resp.status_code}")
        if not has_id:
            return McpReply(None, out_headers)
        if resp.status_code == 202:  # R9: a request with an id must get a response
            raise errors.upstream_unknown("upstream sent no response for a request")
        if resp.status_code >= 400:
            raise errors.upstream_error(f"upstream rejected request: HTTP {resp.status_code}")
        return McpReply(self._decode(resp, message.get("id")), out_headers)

    @staticmethod
    def _decode(resp: BoundedResponse, msg_id: Any) -> dict[str, Any]:
        if resp.is_sse:
            if resp.sse_message is not None:
                return resp.sse_message
            return pick_response(parse_sse_messages(resp.body.decode("utf-8", "replace")), msg_id)
        try:
            doc = json.loads(resp.body)
        except (ValueError, RecursionError) as exc:  # N1: malformed / deeply nested
            raise errors.upstream_unknown("upstream returned invalid JSON") from exc
        if not isinstance(doc, dict):
            raise errors.upstream_unknown("upstream returned a non-object JSON-RPC message")
        if doc.get("id") != msg_id or (("result" in doc) == ("error" in doc)):  # N6
            raise errors.upstream_unknown("upstream returned no response for the request")
        return doc
