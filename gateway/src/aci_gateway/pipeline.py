"""POST /mcp request pipeline (contract order: cheapest rejection first)."""

from __future__ import annotations

import uuid
from dataclasses import dataclass
from typing import Any

from fastapi import Request, Response
from fastapi.responses import JSONResponse

from aci_gateway import errors
from aci_gateway.config import SUPPORTED_ACI_VERSIONS, GatewayConfig
from aci_gateway.dpop import DpopVerifier
from aci_gateway.identity import AgentVerifier, SignedRequest
from aci_gateway.jsonrpc import (
    METHOD_NOT_FOUND,
    RpcError,
    RpcMessage,
    parse_message,
    rpc_error,
    rpc_result,
)
from aci_gateway.observability.hooks import annotate, observe_rpc_error
from aci_gateway.policy import ToolPolicy
from aci_gateway.ratelimit import RpmLimiter
from aci_gateway.tokens import TokenVerifier, UserContext
from aci_gateway.tool_call import ToolCallHandler
from aci_gateway.upstream import CallContext
from aci_gateway.upstream.mcp import McpUpstreamClient

MCP_PROTOCOL_VERSIONS = ("2025-06-18", "2025-03-26", "2024-11-05")
LIFECYCLE_METHODS = frozenset({"initialize", "ping", "tools/list"})  # R3/R4 allow-list
SERVER_VERSION = "0.2.0"


@dataclass(frozen=True)
class PipelineDeps:
    cfg: GatewayConfig
    agents: AgentVerifier
    tokens: TokenVerifier
    agent_limiter: RpmLimiter
    user_limiter: RpmLimiter
    policy: ToolPolicy
    tool_calls: ToolCallHandler
    dpop: DpopVerifier
    mcp: McpUpstreamClient | None = None


async def read_body(request: Request, limit: int) -> bytes:
    declared = request.headers.get("content-length")
    if declared is not None and declared.isdigit() and int(declared) > limit:
        raise errors.bad_request("request body too large", 413)
    chunks: list[bytes] = []
    size = 0
    async for chunk in request.stream():
        size += len(chunk)
        if size > limit:
            raise errors.bad_request("request body too large", 413)
        chunks.append(chunk)
    return b"".join(chunks)


def collect_headers(request: Request) -> dict[str, str]:
    combined: dict[str, str] = {}
    for name, value in request.headers.items():
        key = name.lower()
        combined[key] = f"{combined[key]}, {value}" if key in combined else value
    return combined


def normalize_authority(host: str, scheme: str) -> str:
    """RFC 9421 @authority: lowercase, default port (:443 https / :80 http) omitted."""
    authority = host.strip().lower()
    default = {"https": ":443", "http": ":80"}.get(scheme)
    if default and authority.endswith(default):
        return authority[: -len(default)]
    return authority


def check_version(headers: dict[str, str]) -> None:
    version = headers.get("aci-version")
    if version is not None and version.strip() not in SUPPORTED_ACI_VERSIONS:
        raise errors.version_unsupported(SUPPORTED_ACI_VERSIONS)


class McpPipeline:
    def __init__(self, deps: PipelineDeps) -> None:
        self._d = deps

    async def handle(self, request: Request) -> Response:
        d = self._d
        body = await read_body(request, d.cfg.limits.max_body_bytes)
        headers = collect_headers(request)
        check_version(headers)
        authority = normalize_authority(headers.get("host", ""), request.url.scheme)
        if authority != d.cfg.expected_authority:  # R2: never trust Host blindly
            raise errors.AciError(421, "aci_bad_request", "request is not for this gateway")
        signed = SignedRequest(
            method=request.method,
            authority=authority,
            path=request.url.path,
            query=request.url.query or None,
            headers=headers,
            body=body,
        )
        agent = await d.agents.verify(signed)
        annotate(agent=agent.agent_id, agent_directory=agent.directory_url,
                 agent_keyid=agent.keyid)
        await d.agent_limiter.check(agent.agent_id)
        await d.agents.check_replay(agent)  # R8: nonce stored only after the agent rate limit
        user = await d.tokens.verify(headers.get("authorization"))
        annotate(user=user.sub)  # hashed inside; the raw subject is never stored
        await d.dpop.check(user, headers.get("dpop"), request.method)
        await d.user_limiter.check(user.sub)
        msg = parse_message(body)
        request_id = f"req_{uuid.uuid4().hex}"
        ctx = CallContext(user.sub, agent.agent_id, user.scopes, request_id)
        response = await self._dispatch(msg, user, ctx, headers)
        response.headers["ACI-Request-Id"] = request_id
        return response

    async def _dispatch(
        self, msg: RpcMessage, user: UserContext, ctx: CallContext, headers: dict[str, str]
    ) -> Response:
        if msg.is_notification:  # R3: only real notifications may omit the id
            if not msg.method.startswith("notifications/"):
                raise errors.bad_request("only notifications/* may be sent without an id")
            if self._d.mcp is not None:
                return await self._forward(msg, ctx, headers)
            return Response(status_code=202)
        try:
            if msg.method == "tools/call":
                return await self._tools_call(msg, user, ctx, headers)
            if msg.method in LIFECYCLE_METHODS:
                if self._d.mcp is not None:
                    return await self._forward(msg, ctx, headers)
                return self._local(msg, ctx)
            scope = self._d.cfg.methods.get(msg.method)
            if scope is not None and self._d.mcp is not None:
                return await self._d.tool_calls.handle_mapped(msg, scope, ctx, headers, self._d.mcp)
            raise RpcError(METHOD_NOT_FOUND, f"method not found: {msg.method}")
        except RpcError as exc:
            observe_rpc_error(exc.code)
            return JSONResponse(rpc_error(msg.id, exc.code, exc.message))

    async def _tools_call(
        self, msg: RpcMessage, user: UserContext, ctx: CallContext, headers: dict[str, str]
    ) -> Response:
        return await self._d.tool_calls.handle(msg, user, ctx, headers)

    def _local(self, msg: RpcMessage, ctx: CallContext) -> Response:
        """rest mode: the gateway itself answers MCP lifecycle and tools/list."""
        if msg.method == "initialize":
            return JSONResponse(rpc_result(msg.id, self._initialize_result(msg.params)))
        if msg.method == "ping":
            return JSONResponse(rpc_result(msg.id, {}))
        return JSONResponse(rpc_result(msg.id, self._d.policy.list_result(ctx.scopes)))

    def _initialize_result(self, params: dict[str, Any]) -> dict[str, Any]:
        requested = params.get("protocolVersion")
        version = requested if requested in MCP_PROTOCOL_VERSIONS else MCP_PROTOCOL_VERSIONS[0]
        return {
            "protocolVersion": version,
            "capabilities": {"tools": {"listChanged": False}},
            "serverInfo": {"name": self._d.cfg.service.name, "version": SERVER_VERSION},
            "instructions": "ACI gateway: see /.well-known/aci.json for scopes, pricing and terms.",
        }

    async def _forward(self, msg: RpcMessage, ctx: CallContext, headers: dict[str, str]) -> Response:
        """mcp mode: forward to the upstream MCP server, filtering tools/list."""
        assert self._d.mcp is not None
        reply = await self._d.mcp.forward(msg.raw, ctx, headers)
        if reply.message is None:
            return Response(status_code=202, headers=reply.headers)
        message = reply.message
        if msg.method == "tools/list" and isinstance(message.get("result"), dict):
            tools = message["result"].get("tools", [])
            filtered = self._d.policy.filter_upstream(tools, ctx.scopes)
            message = {**message, "result": {**message["result"], "tools": filtered}}
        return JSONResponse(message, headers=reply.headers)
