"""L3 transaction flow for mutating tools.

DPoP requirement -> Idempotency-Key -> RAR static checks -> CIBA step-up -> RAR consume (atomic)
-> upstream -> receipt. Final outcomes (success, tool error, denial with receipt, upstream outcome
unknown) are stored for idempotent replay; failures where nothing can have executed (upstream not
reached, step-up timeout, bad params) release the key and any consumed limit so the agent can retry
with the same Idempotency-Key. An unknown upstream outcome (P1) keeps the consumed limit and is
replayed as 502/504 aci_upstream_outcome_unknown: a retry must never execute the mutation twice.
"""

from __future__ import annotations

import asyncio
import copy
import logging
from collections.abc import Callable, Coroutine
from dataclasses import dataclass, replace
from typing import Any

from fastapi import Response
from fastapi.responses import JSONResponse

from aci_gateway import errors, rar
from aci_gateway.ciba import CibaClient, render_binding_message
from aci_gateway.ciba_guard import CibaGuard
from aci_gateway.config import GatewayConfig, ToolConfig
from aci_gateway.executor import ExecResult, ToolExecutor
from aci_gateway.idempotency import (
    IdempotencyGuard,
    fingerprint,
    parse_idempotency_key,
    replay,
    store_key,
    upstream_key,
)
from aci_gateway.metering import STATUS_OK, STATUS_RECEIPT_FAILED, STATUS_UPSTREAM_UNKNOWN
from aci_gateway.jsonrpc import INVALID_PARAMS, RpcError, RpcMessage, rpc_result
from aci_gateway.observability.hooks import alarm, observe_ciba
from aci_gateway.receipts import ReceiptInput, ReceiptIssuer, extract_amount
from aci_gateway.state import StateStore
from aci_gateway.tokens import UserContext
from aci_gateway.upstream import CallContext

RECEIPT_META_KEY = "aci/receipt"
RECEIPT_STATUS_META_KEY = "aci/receipt_status"
IN_FLIGHT_SLACK_S = 60
DRAIN_SLACK_S = 30  # receipt signing + state writes after the upstream deadline
log = logging.getLogger("aci_gateway.transaction")


@dataclass(frozen=True)
class Call:
    msg: RpcMessage
    name: str
    tool: ToolConfig
    arguments: dict[str, Any]
    user: UserContext
    ctx: CallContext
    incoming: dict[str, str]
    idempotency_key: str = ""
    approval: dict[str, Any] | None = None


class TransactionRunner:
    def __init__(
        self, *, cfg: GatewayConfig, store: StateStore, executor: ToolExecutor,
        receipts: ReceiptIssuer, ciba: CibaClient | None, clock: Callable[[], float],
    ) -> None:
        self._cfg = cfg
        self._store = store
        self._exec = executor
        self._receipts = receipts
        self._ciba = ciba
        self._clock = clock
        self._ciba_guard = CibaGuard(store, cfg.authorization.ciba) if cfg.authorization.ciba \
            else None
        self._idem = IdempotencyGuard(store, in_flight_ttl_s=_in_flight_ttl(cfg),
                                      max_per_owner=cfg.idempotency.max_keys_per_user)
        self._tasks: set[asyncio.Task[Response]] = set()  # strong refs: no GC mid-flight

    @property
    def in_flight(self) -> int:
        """Detached upstream transactions still running (hot reload keeps old runners alive)."""
        return len(self._tasks)

    async def run(self, call: Call) -> Response:
        if self._cfg.authorization.require_dpop and call.user.cnf_jkt is None:
            raise errors.dpop_invalid("a DPoP-bound token is required for this tool")
        key = parse_idempotency_key(call.incoming.get("idempotency-key"))
        agent, user = call.ctx.agent, call.ctx.user
        call = replace(call, idempotency_key=key,
                       ctx=replace(call.ctx, idempotency_key=upstream_key(agent, user, key)))
        skey = store_key(agent, user, key)
        stored = await self._idem.begin(skey, fingerprint(call.name, call.arguments),
                                        owner=call.user.sub)
        if stored is not None:
            return replay(stored, call.msg.id)
        try:
            call, consumption = await self._prepare(call)
        except errors.AciError as exc:
            if "receipt" not in exc.extra:  # non-final: allow a retry with the same key
                await self._idem.abort(skey)
                raise
            response = exc.to_response()
            await self._idem.complete(skey, response, self._cfg.idempotency.denied_ttl_s)  # P2
            return response
        except BaseException:  # nothing was sent upstream yet (incl. client disconnect)
            await self._idem.abort(skey)
            raise
        # From here the upstream may be called. Run detached + shielded: a client disconnect
        # cancels only this await, never the call, so the key cannot be aborted mid-flight and
        # the final outcome is always stored for replay.
        return await asyncio.shield(self._spawn(self._execute(call, consumption, skey)))

    async def _prepare(self, call: Call) -> tuple[Call, rar.Consumption | None]:
        amount = self._amount(call)
        grant = await self._static_limits(call, amount) if amount is not None else None
        call = await self._step_up(call)
        consumption = None
        if grant is not None and amount is not None:
            consumption = await self._consume(call, grant, amount)
        return call, consumption

    async def _execute(
        self, call: Call, consumption: rar.Consumption | None, skey: str
    ) -> Response:
        try:
            response = await self._call_upstream(call, consumption)
        except (errors.AciError, RpcError):  # definite: not sent / refused, limit released
            await self._idem.abort(skey)
            raise
        await self._idem.complete(skey, response, self._cfg.idempotency.ttl_s)
        return response

    def _spawn(self, coro: Coroutine[Any, Any, Response]) -> asyncio.Task[Response]:
        task = asyncio.get_running_loop().create_task(coro)
        self._tasks.add(task)
        task.add_done_callback(self._reap)
        return task

    def _reap(self, task: asyncio.Task[Response]) -> None:
        self._tasks.discard(task)
        if not task.cancelled() and task.exception() is not None:  # marks it retrieved
            log.debug("detached transaction ended with %r", task.exception())

    async def drain(self) -> None:
        """Lifespan shutdown: let detached upstream calls finish and store their outcome."""
        if not self._tasks:
            return
        timeout = self._cfg.upstream.timeout_s + DRAIN_SLACK_S
        _done, pending = await asyncio.wait(set(self._tasks), timeout=timeout)
        for task in pending:  # in-flight keys then expire on their short TTL (P8)
            alarm("detached_cancelled", "detached transaction still running at shutdown; "
                  "cancelling")
            task.cancel()

    async def _call_upstream(
        self, call: Call, consumption: rar.Consumption | None
    ) -> Response:
        try:
            result = await self._exec.run(call.msg, call.name, call.tool, call.arguments,
                                          call.ctx, call.incoming, defer_ok=True)
        except errors.UpstreamOutcomeUnknown as exc:
            return self._outcome_unknown(call, exc)  # P1: keep the limit consumed
        except (errors.AciError, RpcError):
            await rar.release(self._store, consumption)  # definite: not sent / refused
            raise
        except Exception as exc:  # N1: the request may have left -> never re-execute
            await self._exec.record(call.ctx, call.name, call.tool, STATUS_UPSTREAM_UNKNOWN)
            return self._outcome_unknown(call, errors.upstream_unknown("unexpected failure"), exc)
        try:
            return await self._finish(call, result, consumption)
        except Exception as exc:  # N1: the upstream answered; whatever failed here is ours
            return self._outcome_unknown(call, errors.upstream_unknown("unexpected failure"), exc)

    async def _finish(
        self, call: Call, result: ExecResult, consumption: rar.Consumption | None
    ) -> Response:
        if result.outcome is None or not result.succeeded:
            await rar.release(self._store, consumption)  # upstream refused: nothing was bought
            if result.outcome is None:
                return JSONResponse(result.raw_message)
            return JSONResponse(rpc_result(call.msg.id, result.outcome.result))
        return await self._success(call, result.outcome.result, result.outcome.structured)

    def _amount(self, call: Call) -> rar.Amount | None:
        if call.tool.amount is None:
            return None
        amount = rar.to_amount(extract_amount(call.tool.amount, call.arguments))
        if amount is None:
            raise RpcError(INVALID_PARAMS, "amount argument is required for this tool")
        return amount

    async def _static_limits(self, call: Call, amount: rar.Amount) -> rar.Grant:
        try:
            return rar.select_grant(call.user.authorization_details, amount=amount,
                                    tool=call.tool, operator=self._cfg.service.operator,
                                    now=self._clock())
        except rar.LimitDenied as denial:
            raise await self._limit_denial(call, denial) from denial

    async def _consume(self, call: Call, grant: rar.Grant, amount: rar.Amount) -> rar.Consumption:
        ttl = rar.usage_ttl(grant, self._clock(), self._cfg.authorization.rar_usage_ttl_s)
        try:
            key = rar.grant_key(call.user.claims, call.ctx.agent, grant)  # P5: not per jti
            return await rar.consume(self._store, key=key, grant=grant, amount=amount, ttl_s=ttl)
        except rar.LimitDenied as denial:
            raise await self._limit_denial(call, denial) from denial

    @staticmethod
    def _outcome_unknown(
        call: Call, exc: errors.UpstreamOutcomeUnknown, cause: BaseException | None = None
    ) -> Response:
        alarm("upstream_unknown", exc.message, tool=call.name, agent=call.ctx.agent,
              user=call.ctx.user, request_id=call.ctx.request_id, exc_info=cause)
        return exc.outcome_unknown_response()

    async def _step_up(self, call: Call) -> Call:
        scope_info = self._cfg.authorization.scopes[call.tool.scope]
        if scope_info.step_up != "ciba":
            return call
        assert self._ciba is not None and self._ciba_guard is not None  # config validation
        message = render_binding_message(
            call.tool.approval_message, service=self._cfg.service.name, tool=call.name,
            arguments=call.arguments,
        )
        async with self._ciba_guard.slot(call.user.sub):  # P9: anti-fatigue
            outcome = await self._ciba.request_approval(
                login_hint=call.user.sub, binding_message=message, scope=call.tool.scope)
        await self._ciba_guard.record(call.user.sub, outcome.status)
        observe_ciba(outcome.status)
        approval = outcome.receipt_approval()
        if outcome.status == "denied":
            receipt = await self._deny(replace(call, approval=approval), "step_up_denied")
            raise errors.step_up_denied(receipt)
        if outcome.status != "approved":
            raise errors.step_up_required("user approval timed out",
                                          self._cfg.resource_metadata_url)
        return replace(call, approval=approval)

    async def _limit_denial(self, call: Call, denial: rar.LimitDenied) -> errors.AciError:
        receipt = await self._deny(call, f"limit_exceeded: {denial.reason}")
        return errors.limit_exceeded(denial.reason, denial.remaining, receipt)

    async def _deny(self, call: Call, reason: str) -> str:
        await self._exec.record_denied(call.ctx, call.name, call.tool)
        return await self._receipts.issue(self._receipt_input(call, None, 0, reason))

    def _receipt_input(
        self, call: Call, structured: Any, price: int, denied_reason: str | None = None
    ) -> ReceiptInput:
        return ReceiptInput(
            user=call.user.sub, agent=call.ctx.agent, delegation=call.user.delegation,
            tool_name=call.name, tool=call.tool, arguments=call.arguments,
            structured_result=structured, price_krw=price,
            idempotency_key=call.idempotency_key, approval=call.approval,
            denied_reason=denied_reason,
        )

    async def _success(self, call: Call, result: dict[str, Any], structured: Any) -> Response:
        """The mutation happened: meter it and attach a receipt. A receipt failure must never
        surface as a bare 500 (the agent would retry a completed mutation): it is metered as
        receipt_failed, alarmed, and the result is returned flagged (R1)."""
        price = self._exec.price_for(call.tool.scope)
        body = copy.deepcopy(result)
        meta = body.get("_meta") if isinstance(body.get("_meta"), dict) else {}
        try:
            jws = await self._receipts.issue(self._receipt_input(call, structured, price))
        except Exception as exc:
            alarm("receipt_failed", "receipt signing failed after the mutation", tool=call.name,
                  agent=call.ctx.agent, user=call.ctx.user, request_id=call.ctx.request_id,
                  exc_info=exc)
            await self._exec.record(call.ctx, call.name, call.tool, STATUS_RECEIPT_FAILED)
            body["_meta"] = {**meta, RECEIPT_STATUS_META_KEY: "failed"}
            return JSONResponse(rpc_result(call.msg.id, body),
                                headers={"ACI-Receipt-Status": "failed"})
        await self._exec.record(call.ctx, call.name, call.tool, STATUS_OK)
        body["_meta"] = {**meta, RECEIPT_META_KEY: jws}
        return JSONResponse(rpc_result(call.msg.id, body), headers={"ACI-Receipt": jws})


def _in_flight_ttl(cfg: GatewayConfig) -> int:
    """P8: an in-flight key only has to outlive one upstream call plus one CIBA approval."""
    ciba = cfg.authorization.ciba.timeout_s if cfg.authorization.ciba is not None else 0.0
    return int(cfg.upstream.timeout_s + ciba) + IN_FLIGHT_SLACK_S
