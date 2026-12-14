"""`ObservabilityQueries`: read-only views for the admin plugin (all JSON-ready dicts).

Shapes agreed with gateway (phase 4); raw user identifiers are never returned except inside a
receipt's own signed claims (`receipt(id)`), which the operator may inspect.
"""

from __future__ import annotations

import logging
from typing import TYPE_CHECKING, Any

from aci_gateway.observability.events import MAX_LIMIT, PERSISTED_KINDS
from aci_gateway.observability.receipt_queries import ReceiptQueries

if TYPE_CHECKING:
    from aci_gateway.observability.core import Observability
    from aci_gateway.storage import Database

DAY_S = 86_400
MAX_USAGE_ROWS = 1_000
TOP_TOOLS = 5
BILLABLE = "('ok', 'tool_error')"
GROUP_BY = {"tool": "tool", "agent": "agent", "result": "status",
            "day": "strftime('%Y-%m-%d', ts, 'unixepoch')"}
log = logging.getLogger("aci_gateway.observability.queries")


def _rate(count: int, seconds: int) -> float:
    return round(count / seconds, 3)


def _pct(part: int, whole: int) -> float:
    return round(100.0 * part / whole, 2) if whole else 0.0


class ObservabilityQueries:
    def __init__(self, obs: Observability, *, db: Database | None, store: Any, fetcher: Any,
                 receipt_jwks: dict[str, Any] | None) -> None:
        self._obs = obs
        self._db = db
        self._store = store
        self._fetcher = fetcher
        self._receipts = (ReceiptQueries(db, receipt_jwks, obs.hash_user)
                          if db is not None else None)

    # traffic ---------------------------------------------------------------------------------

    def timeseries(self, metric: str, window: str = "1h",
                   step_s: int | None = None) -> list[dict[str, Any]]:
        return self._obs.timeseries.query(metric, window, step_s)

    async def overview(self) -> dict[str, Any]:
        obs, ts = self._obs, self._obs.timeseries
        now = obs.clock()
        s1m, s5m, s1h = ts.summary(60), ts.summary(300), ts.summary(3_600)
        upstream = {o["outcome"]: int(v) for o, v in obs.metrics.upstream.items()}
        return {
            "uptime_s": round(now - obs.started_at, 1),
            "version": obs.version,
            "config_sha": obs.config_sha,
            "req_per_s": {"1m": _rate(s1m["requests"], 60), "5m": _rate(s5m["requests"], 300),
                          "1h": _rate(s1h["requests"], 3_600)},
            "error_pct_1h": _pct(s1h["errors"], s1h["requests"]),
            "latency_ms": s1h["latency_ms"],
            "top_tools": [{"tool": r["key"], "calls": r["calls"]}
                          for r in await self.usage(group_by="tool", limit=TOP_TOOLS)],
            "denials_by_reason": {k["reason"]: int(v) for k, v in obs.metrics.denials.items()},
            "alarms_24h": await self._alarms_since(now - DAY_S),
            "upstream": {**upstream, "error_pct_5m": _pct(s5m["upstream_errors"],
                                                          s5m["upstream_requests"])},
            "state": await self.state_health(),
            "receipt_head": await self._receipts.head() if self._receipts else None,
        }

    async def _alarms_since(self, since_ts: float) -> int:
        if self._obs.event_store is not None:
            return await self._obs.event_store.count_since("alarm", since_ts)
        return self._obs.events.count(["alarm"], since_ts)

    async def usage(self, *, from_ts: float | None = None, to_ts: float | None = None,
                    group_by: str = "tool", limit: int = 100) -> list[dict[str, Any]]:
        """Aggregates over the usage table; default range = the last 24 hours."""
        if group_by not in GROUP_BY:
            raise ValueError(f"group_by must be one of {tuple(GROUP_BY)}")
        if self._db is None:
            return []
        to_ts = self._obs.clock() if to_ts is None else to_ts
        from_ts = to_ts - DAY_S if from_ts is None else from_ts
        if from_ts > to_ts:
            raise ValueError("from must not be after to")
        expr = GROUP_BY[group_by]
        order = "k" if group_by == "day" else "calls DESC, k"
        sql = (f"SELECT {expr} AS k, COUNT(*) AS calls, "
               f"SUM(CASE WHEN status IN {BILLABLE} THEN 1 ELSE 0 END), SUM(price_krw) "
               f"FROM usage WHERE ts >= ? AND ts < ? GROUP BY k ORDER BY {order} LIMIT ?")
        params = (int(from_ts), int(to_ts) + 1, max(1, min(limit, MAX_USAGE_ROWS)))
        rows = await self._db.read(lambda c: c.execute(sql, params).fetchall())
        return [{"key": k, "calls": n, "billable_calls": b or 0, "price_krw": p or 0}
                for k, n, b, p in rows]

    # receipts --------------------------------------------------------------------------------

    def _require_receipts(self) -> ReceiptQueries:
        if self._receipts is None:
            raise RuntimeError("no database configured")
        return self._receipts

    async def receipts(self, *, cursor: str | None = None, limit: int = 50,
                       tool: str | None = None, result: str | None = None) -> dict[str, Any]:
        return await self._require_receipts().list(cursor=cursor, limit=limit, tool=tool,
                                                   result=result)

    async def receipt(self, rid: str, *, include_jws: bool = False) -> dict[str, Any] | None:
        """include_jws: editors only (the raw JWS carries the raw user subject, A8)."""
        return await self._require_receipts().get(rid, include_jws=include_jws)

    async def verify_receipts(self, from_id: str | None = None, to_id: str | None = None,
                              max_rows: int = 100_000) -> dict[str, Any]:
        return await self._require_receipts().verify(from_id, to_id, max_rows)

    # events, agents, directories, state ------------------------------------------------------

    async def events(self, *, since_id: int | None = None, kind: str | None = None,
                     severity: str | None = None, limit: int = 100) -> list[dict[str, Any]]:
        """Newest first: the in-process ring merged with persisted alarm/config_change rows."""
        limit = max(1, min(limit, MAX_LIMIT))
        merged = {e.id: e for e in self._obs.events.recent(since_id=since_id, kind=kind,
                                                           severity=severity, limit=limit)}
        store = self._obs.event_store
        if store is not None and (kind is None or kind in PERSISTED_KINDS):
            for e in await store.list(since_id=since_id, kind=kind, severity=severity,
                                      limit=limit):
                merged.setdefault(e.id, e)
        ordered = sorted(merged.values(), key=lambda e: e.id, reverse=True)[:limit]
        return [e.to_dict() for e in ordered]

    def directories(self) -> list[dict[str, Any]]:
        snapshot = getattr(self._fetcher, "snapshot", None)
        return snapshot() if callable(snapshot) else []

    async def agents(self) -> list[dict[str, Any]]:
        keys = {d["url"]: d["verified_keys"] for d in self.directories()}
        calls = {r["key"]: r["calls"] for r in await self.usage(group_by="agent",
                                                                 limit=MAX_USAGE_ROWS)}
        out = []
        for rec in self._obs.agents.snapshot():
            out.append({**rec, "key_thumbprints": keys.get(rec["directory_url"] or "", []),
                        "tool_calls_24h": calls.pop(rec["agent"], 0)})
        for agent, n in calls.items():  # seen only in the usage table (e.g. before a restart)
            out.append({"agent": agent, "directory_url": None, "last_keyid": None,
                        "last_seen": None, "requests_24h": None, "key_thumbprints": [],
                        "tool_calls_24h": n})
        return out

    async def state_health(self) -> dict[str, Any]:
        health = getattr(self._store, "health", None)
        if not callable(health):
            return {"backend": type(self._store).__name__ if self._store else None, "ok": None,
                    "ping_ms": None, "keys": None}
        try:
            return dict(await health())
        except Exception as exc:  # report, never raise into the admin view
            log.warning("state health check failed: %r", exc)
            return {"backend": getattr(self._store, "backend", None), "ok": False,
                    "ping_ms": None, "keys": None, "error": type(exc).__name__}
