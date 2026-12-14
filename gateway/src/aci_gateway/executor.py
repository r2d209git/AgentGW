"""Upstream tool execution plus usage metering (shared by read-only and mutating tools)."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from aci_gateway import errors
from aci_gateway.config import ToolConfig
from aci_gateway.jsonrpc import RpcError, RpcMessage
from aci_gateway.metering import (
    BILLABLE_JSONRPC_CODES,
    STATUS_DENIED,
    STATUS_OK,
    STATUS_TOOL_ERROR,
    STATUS_UPSTREAM_ERROR,
    STATUS_UPSTREAM_UNKNOWN,
    UsageMeter,
)
from aci_gateway.observability.hooks import alarm, track_upstream
from aci_gateway.upstream import CallContext, ToolOutcome
from aci_gateway.upstream.mcp import McpUpstreamClient
from aci_gateway.upstream.rest import RestUpstreamClient



@dataclass(frozen=True)
class ExecResult:
    outcome: ToolOutcome | None  # None -> upstream (mcp mode) returned a JSON-RPC error
    raw_message: dict[str, Any] | None = None

    @property
    def succeeded(self) -> bool:
        return self.outcome is not None and not self.outcome.is_error

    @property
    def status(self) -> str:
        """R9 metering class: only agent-caused input errors are billable tool_errors."""
        if self.outcome is not None:
            return STATUS_OK if not self.outcome.is_error else STATUS_TOOL_ERROR
        error = (self.raw_message or {}).get("error")
        code = error.get("code") if isinstance(error, dict) else None
        return STATUS_TOOL_ERROR if code in BILLABLE_JSONRPC_CODES else STATUS_UPSTREAM_ERROR


class ToolExecutor:
    def __init__(
        self, meter: UsageMeter, *, rest: RestUpstreamClient | None = None,
        mcp: McpUpstreamClient | None = None,
    ) -> None:
        self._meter = meter
        self._rest = rest
        self._mcp = mcp

    def price_for(self, scope: str) -> int:
        return self._meter.price_for(scope)

    async def record(self, ctx: CallContext, name: str, tool: ToolConfig, status: str) -> None:
        await self.record_scope(ctx, name, tool.scope, status)

    async def record_scope(self, ctx: CallContext, name: str, scope: str, status: str) -> None:
        """Never raises (N1): a usage-DB failure must not turn a completed (or possibly
        completed) upstream call into an error that invites a retry. Alarm instead."""
        try:
            await self._meter.record(agent=ctx.agent, user=ctx.user, tool=name, scope=scope,
                                     status=status, request_id=ctx.request_id)
        except Exception as exc:
            alarm("metering_failed", f"usage record failed status={status}", tool=name,
                  agent=ctx.agent, user=ctx.user, request_id=ctx.request_id, exc_info=exc)

    async def record_denied(self, ctx: CallContext, name: str, tool: ToolConfig) -> None:
        await self.record(ctx, name, tool, STATUS_DENIED)

    async def run(
        self, msg: RpcMessage, name: str, tool: ToolConfig, arguments: dict[str, Any],
        ctx: CallContext, incoming: dict[str, str], *, defer_ok: bool = False,
    ) -> ExecResult:
        """Call upstream and meter it. defer_ok: the caller meters success itself (after the
        receipt is signed, R1)."""
        try:
            with track_upstream() as timer:
                result = await self._call(msg, tool, arguments, ctx, incoming)
                timer.status(result.status)
        except errors.UpstreamOutcomeUnknown:
            await self.record(ctx, name, tool, STATUS_UPSTREAM_UNKNOWN)  # P1
            raise
        except errors.AciError:
            await self.record(ctx, name, tool, STATUS_UPSTREAM_ERROR)
            raise
        except RpcError:
            await self.record(ctx, name, tool, STATUS_TOOL_ERROR)
            raise
        if not (defer_ok and result.status == STATUS_OK):
            await self.record(ctx, name, tool, result.status)
        return result

    async def _call(
        self, msg: RpcMessage, tool: ToolConfig, arguments: dict[str, Any],
        ctx: CallContext, incoming: dict[str, str],
    ) -> ExecResult:
        if self._rest is not None:
            return ExecResult(await self._rest.call_tool(tool, arguments, ctx))
        assert self._mcp is not None
        reply = await self._mcp.forward(msg.raw, ctx, incoming)
        message = reply.message or {}
        if isinstance(message.get("error"), dict):  # definite JSON-RPC error (N6)
            return ExecResult(None, message)
        result = message.get("result")
        if not isinstance(result, dict):
            raise errors.upstream_unknown("upstream returned a malformed tools/call result")
        return ExecResult(ToolOutcome(result))
