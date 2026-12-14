"""tools/call dispatch: default-deny policy, scope check, then read-only or L3 transaction path."""

from __future__ import annotations

from typing import Any

from fastapi import Response
from fastapi.responses import JSONResponse

from aci_gateway import errors
from aci_gateway.executor import ExecResult, ToolExecutor
from aci_gateway.jsonrpc import INVALID_PARAMS, RpcError, RpcMessage, rpc_result
from aci_gateway.metering import STATUS_DENIED, STATUS_OK, STATUS_UPSTREAM_ERROR
from aci_gateway.observability.hooks import annotate, track_upstream
from aci_gateway.policy import ToolPolicy
from aci_gateway.tokens import UserContext
from aci_gateway.transaction import Call, TransactionRunner
from aci_gateway.upstream import CallContext
from aci_gateway.upstream.mcp import McpUpstreamClient


def _tool_args(msg: RpcMessage) -> tuple[str, dict[str, Any]]:
    name = msg.params.get("name")
    if not isinstance(name, str) or not name:
        raise RpcError(INVALID_PARAMS, "tools/call requires a tool name")
    arguments = msg.params.get("arguments", {})
    if arguments is None:
        arguments = {}
    if not isinstance(arguments, dict):
        raise RpcError(INVALID_PARAMS, "tools/call arguments must be an object")
    return name, arguments


def _mapped_status(message: dict[str, Any]) -> str:
    return ExecResult(None, message).status if "error" in message else STATUS_OK


class ToolCallHandler:
    def __init__(
        self, *, policy: ToolPolicy, executor: ToolExecutor, transactions: TransactionRunner,
        resource_metadata_url: str,
    ) -> None:
        self._policy = policy
        self._exec = executor
        self._tx = transactions
        self._rm_url = resource_metadata_url

    async def handle(
        self, msg: RpcMessage, user: UserContext, ctx: CallContext, incoming: dict[str, str]
    ) -> Response:
        name, arguments = _tool_args(msg)
        annotate(tool=name)
        tool = self._policy.get(name)
        if tool is None:
            raise RpcError(INVALID_PARAMS, f"unknown tool: {name}")
        self._policy.validate_arguments(name, arguments)  # R6: before scope/upstream
        if tool.scope not in user.scopes:
            await self._exec.record_denied(ctx, name, tool)
            raise errors.insufficient_scope(tool.scope, self._rm_url)
        if tool.mutating:
            return await self._tx.run(Call(msg, name, tool, arguments, user, ctx, incoming))
        result = await self._exec.run(msg, name, tool, arguments, ctx, incoming)
        if result.outcome is None:
            return JSONResponse(result.raw_message)
        return JSONResponse(rpc_result(msg.id, result.outcome.result))

    async def handle_mapped(
        self, msg: RpcMessage, scope: str, ctx: CallContext, incoming: dict[str, str],
        mcp: McpUpstreamClient,
    ) -> Response:
        """R4: config-mapped MCP method (e.g. resources/read): scope-checked and metered."""
        annotate(tool=msg.method)
        if scope not in ctx.scopes:
            await self._exec.record_scope(ctx, msg.method, scope, STATUS_DENIED)
            raise errors.insufficient_scope(scope, self._rm_url)
        try:
            with track_upstream() as timer:
                reply = await mcp.forward(msg.raw, ctx, incoming)
                timer.status(_mapped_status(reply.message or {}))
        except errors.AciError:
            await self._exec.record_scope(ctx, msg.method, scope, STATUS_UPSTREAM_ERROR)
            raise
        message = reply.message or {}
        status = _mapped_status(message)
        await self._exec.record_scope(ctx, msg.method, scope, status)
        return JSONResponse(message, headers=reply.headers)
