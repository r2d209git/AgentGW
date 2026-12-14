"""SQLite persistence for usage records and the receipt hash chain.

All writes run on one dedicated writer thread (never on the event loop). The receipt chain is
extended by `append_receipt(build)`, which reads the chain head and inserts the new row on that
thread under the connection lock inside one `BEGIN IMMEDIATE` transaction (R10), so `prev` links
stay correct even with several processes sharing the database file; UNIQUE(prev) rejects forks.
"""

from __future__ import annotations

import asyncio
import logging
import secrets
import sqlite3
import threading
from collections.abc import Callable
from concurrent.futures import Future, ThreadPoolExecutor
from dataclasses import astuple, dataclass
from pathlib import Path
from typing import Any, TypeVar

from aci_gateway.observability.codec import SALT_BYTES, USER_HASH_CHARS, jws_payload, user_hash
from aci_gateway.observability.hooks import observe_receipt

_T = TypeVar("_T")
log = logging.getLogger("aci_gateway.storage")

_SCHEMA = """
CREATE TABLE IF NOT EXISTS usage (
    id TEXT PRIMARY KEY,
    ts INTEGER NOT NULL,
    agent TEXT NOT NULL,
    user TEXT NOT NULL,
    tool TEXT NOT NULL,
    scope TEXT NOT NULL,
    unit TEXT NOT NULL,
    price_krw INTEGER NOT NULL,
    status TEXT NOT NULL,
    request_id TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS receipts (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    rid TEXT NOT NULL UNIQUE,
    ts INTEGER NOT NULL,
    jws TEXT NOT NULL,
    prev TEXT
);
-- R10: a chain link can be used only once, so concurrent writers can never fork the chain.
CREATE UNIQUE INDEX IF NOT EXISTS receipts_prev_unique ON receipts(prev);
CREATE INDEX IF NOT EXISTS usage_ts ON usage(ts);
-- phase 4: persisted operator events (alarm, config_change); no raw user identifiers.
CREATE TABLE IF NOT EXISTS admin_events (
    id INTEGER PRIMARY KEY,
    ts REAL NOT NULL,
    kind TEXT NOT NULL,
    severity TEXT NOT NULL,
    tool TEXT,
    agent TEXT,
    user_hash TEXT,
    code TEXT NOT NULL,
    message TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS admin_events_ts ON admin_events(ts);
-- A8: per-install secrets/settings (install_salt keys the pseudonymous user hash).
CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
"""
# phase 4: denormalised receipt columns for admin listing/filtering (filled from the JWS payload).
_RECEIPT_SUMMARY_COLUMNS = (("tool", "TEXT"), ("result", "TEXT"), ("agent", "TEXT"),
                            ("user_hash", "TEXT"), ("price_krw", "INTEGER"))
_BACKFILL_BATCH = 500
BUSY_TIMEOUT_S = 5.0  # wait for another process holding the write lock


@dataclass(frozen=True)
class UsageRecord:
    id: str
    ts: int
    agent: str
    user: str
    tool: str
    scope: str
    unit: str
    price_krw: int
    status: str  # ok | tool_error | upstream_error | denied | receipt_failed
    request_id: str


@dataclass(frozen=True)
class ReceiptRow:
    rid: str
    ts: int
    jws: str
    prev: str | None


ReceiptBuilder = Callable[[str | None], ReceiptRow]  # last chain jws (or None) -> new row
SqlFn = Callable[[sqlite3.Connection], _T]


def receipt_summary(jws: str, salt: bytes) -> tuple[Any, ...]:
    claims = jws_payload(jws)
    billing = claims.get("billing") if isinstance(claims.get("billing"), dict) else {}
    price = billing.get("price_krw")
    return (
        str(claims.get("tool", "")),
        "denied" if claims.get("result") == "denied" else "ok",
        str(claims.get("agent", "")),
        user_hash(claims.get("user"), salt),
        price if isinstance(price, int) and not isinstance(price, bool) else 0,
    )


class Database:
    """Single-connection SQLite store (one gateway instance) with a dedicated writer thread."""

    def __init__(self, path: str | Path) -> None:
        if str(path) != ":memory:":
            Path(path).parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(
            str(path), check_same_thread=False, isolation_level=None, timeout=BUSY_TIMEOUT_S
        )
        self._lock = threading.Lock()
        self._writer = ThreadPoolExecutor(max_workers=1, thread_name_prefix="aci-sqlite")
        with self._lock:
            if str(path) != ":memory:":
                self._conn.execute("PRAGMA journal_mode=WAL")
            self._conn.executescript(_SCHEMA)
            self.install_salt = self._load_salt()
            self._migrate_receipts()

    def _load_salt(self) -> bytes:
        """A8: 32 random bytes created once per database (shared by every process using it)."""
        self._conn.execute("INSERT OR IGNORE INTO meta (key, value) VALUES ('install_salt', ?)",
                           (secrets.token_hex(SALT_BYTES),))
        row = self._conn.execute("SELECT value FROM meta WHERE key = 'install_salt'").fetchone()
        return bytes.fromhex(row[0])

    def _migrate_receipts(self) -> None:
        """Add the phase-4 summary columns to an older database and backfill them."""
        have = {row[1] for row in self._conn.execute("PRAGMA table_info(receipts)")}
        for name, sql_type in _RECEIPT_SUMMARY_COLUMNS:
            if name not in have:
                self._conn.execute(f"ALTER TABLE receipts ADD COLUMN {name} {sql_type}")
        while True:
            rows = self._conn.execute(
                "SELECT seq, jws FROM receipts WHERE tool IS NULL OR (user_hash IS NOT NULL "
                "AND length(user_hash) != ?) LIMIT ?", (USER_HASH_CHARS, _BACKFILL_BATCH)
            ).fetchall()
            if not rows:
                return
            self._conn.executemany(
                "UPDATE receipts SET tool=?, result=?, agent=?, user_hash=?, price_krw=? "
                "WHERE seq=?", [(*receipt_summary(jws, self.install_salt), seq) for seq, jws in rows])

    async def _on_writer(self, fn: Callable[[], _T]) -> _T:
        return await asyncio.get_running_loop().run_in_executor(self._writer, fn)

    async def insert_usage(self, rec: UsageRecord) -> None:
        await self._on_writer(lambda: self._insert_usage_sync(rec))

    def _insert_usage_sync(self, rec: UsageRecord) -> None:
        with self._lock:
            self._conn.execute("INSERT INTO usage VALUES (?,?,?,?,?,?,?,?,?,?)", astuple(rec))

    async def append_receipt(self, build: ReceiptBuilder) -> ReceiptRow:
        """Atomically extend the receipt chain: build(last_jws) runs on the writer thread."""
        try:
            row = await self._on_writer(lambda: self._append_receipt_sync(build))
        except BaseException:
            observe_receipt("failed")
            raise
        observe_receipt("denied" if jws_payload(row.jws).get("result") == "denied" else "issued")
        return row

    def _append_receipt_sync(self, build: ReceiptBuilder) -> ReceiptRow:
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")  # takes the DB write lock before reading the head
            try:
                row = self._conn.execute(
                    "SELECT jws FROM receipts ORDER BY seq DESC LIMIT 1"
                ).fetchone()
                new = build(row[0] if row else None)
                self._conn.execute(
                    "INSERT INTO receipts (rid, ts, jws, prev, tool, result, agent, user_hash, "
                    "price_krw) VALUES (?,?,?,?,?,?,?,?,?)",
                    (new.rid, new.ts, new.jws, new.prev, *receipt_summary(new.jws, self.install_salt)),
                )
            except BaseException:
                self._conn.execute("ROLLBACK")
                raise
            self._conn.execute("COMMIT")
        return new

    async def read(self, fn: SqlFn[_T]) -> _T:
        """Run a read-only query function on the writer thread (admin queries, phase 4)."""
        return await self._on_writer(lambda: self._locked(fn))

    def submit(self, fn: SqlFn[Any]) -> Future[Any]:
        """Fire-and-forget write on the writer thread (event persistence); never blocks."""
        return self._writer.submit(lambda: self._locked(fn))

    def _locked(self, fn: SqlFn[_T]) -> _T:
        with self._lock:
            return fn(self._conn)

    # Read-only helpers (tests / admin; not on the request hot path) stay synchronous.

    def list_usage(self) -> list[UsageRecord]:
        with self._lock:
            rows = self._conn.execute("SELECT * FROM usage ORDER BY ts, rowid").fetchall()
        return [UsageRecord(*row) for row in rows]

    def last_receipt_jws(self) -> str | None:
        with self._lock:
            row = self._conn.execute("SELECT jws FROM receipts ORDER BY seq DESC LIMIT 1").fetchone()
        return row[0] if row else None

    def list_receipts(self) -> list[tuple[str, str, str | None]]:
        with self._lock:
            rows = self._conn.execute("SELECT rid, jws, prev FROM receipts ORDER BY seq").fetchall()
        return [(r[0], r[1], r[2]) for r in rows]

    def close(self) -> None:
        self._writer.shutdown(wait=True)
        with self._lock:
            self._conn.close()
