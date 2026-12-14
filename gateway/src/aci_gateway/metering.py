"""Usage metering: one record per tools/call."""

from __future__ import annotations

import uuid
from collections.abc import Callable

from aci_gateway.config import MeteringConfig
from aci_gateway.storage import Database, UsageRecord

UNIT_TOOL_CALL = "tool_call"
STATUS_OK = "ok"
STATUS_TOOL_ERROR = "tool_error"
STATUS_UPSTREAM_ERROR = "upstream_error"
STATUS_DENIED = "denied"
STATUS_UPSTREAM_UNKNOWN = "upstream_unknown"  # P1: sent upstream, outcome unknown (not billed)
STATUS_RECEIPT_FAILED = "receipt_failed"  # R1: mutation done, receipt signing failed (not billed)
BILLABLE_STATUSES = frozenset({STATUS_OK, STATUS_TOOL_ERROR})
# R9: only agent-caused input errors are billable tool_errors; everything else is upstream_error.
DEFAULT_BILLABLE_HTTP_STATUS = frozenset({400, 404, 409, 422})
BILLABLE_JSONRPC_CODES = frozenset({-32602})  # invalid params


class UsageMeter:
    def __init__(self, cfg: MeteringConfig, db: Database, clock: Callable[[], float]) -> None:
        self._prices = dict(cfg.price_krw)
        self._db = db
        self._clock = clock

    def price_for(self, scope: str) -> int:
        return self._prices.get(scope, 0)

    async def record(
        self, *, agent: str, user: str, tool: str, scope: str, status: str, request_id: str
    ) -> UsageRecord:
        """Persist a usage record.

        Billable: ok and tool_error (agent-caused input errors, proposal §08).
        Not billable (price 0): upstream_error and denied.
        """
        price = self.price_for(scope) if status in BILLABLE_STATUSES else 0
        rec = UsageRecord(
            id=f"use_{uuid.uuid4().hex}",
            ts=int(self._clock()),
            agent=agent,
            user=user,
            tool=tool,
            scope=scope,
            unit=UNIT_TOOL_CALL,
            price_krw=price,
            status=status,
            request_id=request_id,
        )
        await self._db.insert_usage(rec)
        return rec
