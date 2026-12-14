"""sqlite persistence of `alarm` / `config_change` events (table admin_events, 90-day retention)."""

from __future__ import annotations

import logging
import sqlite3
from collections.abc import Callable
from concurrent.futures import Future
from typing import TYPE_CHECKING, Any

from aci_gateway.observability.events import MAX_LIMIT, PERSISTED_KINDS, Event

if TYPE_CHECKING:
    from aci_gateway.storage import Database

DAY_S = 86_400
PURGE_EVERY = 500  # inserts between retention sweeps
_COLUMNS = "id, ts, kind, severity, code, message, tool, agent, user_hash"
log = logging.getLogger("aci_gateway.observability.event_store")


def _row_to_event(row: tuple[Any, ...]) -> Event:
    return Event(*row)


class EventStore:
    def __init__(self, db: Database, *, clock: Callable[[], float], retention_days: int) -> None:
        self._db = db
        self._clock = clock
        self._retention_s = retention_days * DAY_S
        self._inserted = 0

    def persist(self, event: Event) -> None:
        """EventLog sink: queue the insert on the DB writer thread; never blocks or raises."""
        if event.kind not in PERSISTED_KINDS:
            return
        self._inserted += 1
        purge = self._inserted % PURGE_EVERY == 0
        cutoff = self._clock() - self._retention_s

        def write(conn: sqlite3.Connection) -> None:
            conn.execute(f"INSERT OR IGNORE INTO admin_events ({_COLUMNS}) VALUES "
                         "(?,?,?,?,?,?,?,?,?)",
                         (event.id, event.ts, event.kind, event.severity, event.code,
                          event.message, event.tool, event.agent, event.user_hash))
            if purge:
                conn.execute("DELETE FROM admin_events WHERE ts < ?", (cutoff,))

        try:
            self._db.submit(write).add_done_callback(_log_failure)
        except RuntimeError:  # writer already shut down
            log.error("event dropped after database close id=%s kind=%s", event.id, event.kind)

    async def purge(self) -> int:
        cutoff = self._clock() - self._retention_s
        return await self._db.read(
            lambda conn: conn.execute("DELETE FROM admin_events WHERE ts < ?", (cutoff,)).rowcount)

    async def list(
        self, *, since_id: int | None = None, kind: str | None = None,
        severity: str | None = None, limit: int = 100,
    ) -> list[Event]:
        """Newest first."""
        clauses, params = ["1=1"], []
        for column, value in (("kind", kind), ("severity", severity)):
            if value is not None:
                clauses.append(f"{column} = ?")
                params.append(value)
        if since_id is not None:
            clauses.append("id > ?")
            params.append(since_id)
        params.append(max(1, min(limit, MAX_LIMIT)))
        sql = (f"SELECT {_COLUMNS} FROM admin_events WHERE {' AND '.join(clauses)} "
               "ORDER BY id DESC LIMIT ?")
        rows = await self._db.read(lambda conn: conn.execute(sql, params).fetchall())
        return [_row_to_event(r) for r in rows]

    async def count_since(self, kind: str, since_ts: float) -> int:
        row = await self._db.read(lambda conn: conn.execute(
            "SELECT COUNT(*) FROM admin_events WHERE kind = ? AND ts >= ?",
            (kind, since_ts)).fetchone())
        return int(row[0])


def _log_failure(future: Future[Any]) -> None:
    exc = future.exception()
    if exc is not None:
        log.error("event persistence failed: %r", exc)
