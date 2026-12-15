"""Receipt listing (cursor paging), detail, and hash-chain + signature verification."""

from __future__ import annotations

import asyncio
import json
import sqlite3
from typing import TYPE_CHECKING, Any

import agentgw_core

from agentgw.observability.codec import UserHasher, jws_parts

if TYPE_CHECKING:
    from agentgw.storage import Database

RECEIPT_TYP = "aci-receipt+jwt"
MAX_PAGE = 200
VERIFY_CHUNK = 500
DEFAULT_VERIFY_MAX_ROWS = 100_000
RESULT_FILTERS = ("ok", "denied")
_LIST_COLUMNS = "seq, rid, ts, tool, result, agent, user_hash, price_krw"
Row = tuple[Any, ...]


def _item(row: Row) -> dict[str, Any]:
    seq, rid, ts, tool, result, agent, uhash, price = row
    return {"id": rid, "seq": seq, "ts": ts, "tool": tool, "result": result, "agent": agent,
            "user_hash": uhash, "price_krw": price}


def _check_row(row: Row, prev_jws: str | None, jwks: str | None) -> str | None:
    """None if the receipt is intact, else the failure reason."""
    _seq, rid, jws, prev = row
    expected = agentgw_core.sha256_b64url(prev_jws.encode("ascii")) if prev_jws else None
    if prev != expected:
        return "prev_mismatch"
    header, claims = jws_parts(jws)
    if header.get("typ") != RECEIPT_TYP:
        return "typ_invalid"
    if jwks is not None:
        try:
            agentgw_core.jws_verify(jws, jwks, ["EdDSA"])
        except (agentgw_core.AciCoreError, ValueError):
            return "signature_invalid"
    if claims.get("rid") != rid or claims.get("prev") != prev:
        return "claims_mismatch"
    return None


def check_chunk(
    rows: list[Row], prev_jws: str | None, jwks: str | None
) -> tuple[int, dict[str, str] | None, str | None]:
    """Verify consecutive rows; returns (checked, first_bad, last_jws)."""
    checked = 0
    for row in rows:
        checked += 1
        reason = _check_row(row, prev_jws, jwks)
        if reason is not None:
            return checked, {"id": row[1], "reason": reason}, prev_jws
        prev_jws = row[2]
    return checked, None, prev_jws


class ReceiptQueries:
    def __init__(self, db: Database, receipt_jwks: dict[str, Any] | None,
                 hasher: UserHasher | None = None) -> None:
        self._db = db
        self._hash_user = hasher or UserHasher(db.install_salt)
        self._jwks = json.dumps(receipt_jwks) if receipt_jwks else None

    async def list(self, *, cursor: str | None = None, limit: int = 50, tool: str | None = None,
                   result: str | None = None) -> dict[str, Any]:
        """Newest first; `next_cursor` is opaque (pass it back as `cursor`)."""
        if cursor is not None and not cursor.isdigit():
            raise ValueError("invalid cursor")
        if result is not None and result not in RESULT_FILTERS:
            raise ValueError(f"result must be one of {RESULT_FILTERS}")
        limit = max(1, min(limit, MAX_PAGE))
        clauses, params = ["1=1"], []
        for column, value in (("tool", tool), ("result", result)):
            if value is not None:
                clauses.append(f"{column} = ?")
                params.append(value)
        if cursor is not None:
            clauses.append("seq < ?")
            params.append(int(cursor))
        sql = (f"SELECT {_LIST_COLUMNS} FROM receipts WHERE {' AND '.join(clauses)} "
               "ORDER BY seq DESC LIMIT ?")
        rows = await self._db.read(lambda c: c.execute(sql, [*params, limit + 1]).fetchall())
        items = [_item(r) for r in rows[:limit]]
        more = len(rows) > limit
        return {"items": items, "next_cursor": str(items[-1]["seq"]) if more else None}

    async def get(self, rid: str, *, include_jws: bool = False) -> dict[str, Any] | None:
        """A8: the `user` claim is replaced by `user_hash`; the raw JWS (which contains the
        subject) is returned only when `include_jws` (the admin API grants it to editors)."""
        row = await self._db.read(lambda c: c.execute(
            "SELECT rid, seq, ts, prev, jws FROM receipts WHERE rid = ?", (rid,)).fetchone())
        if row is None:
            return None
        _header, claims = jws_parts(row[4])
        uhash = self._hash_user(claims.pop("user", None))
        return {"id": row[0], "seq": row[1], "ts": row[2], "prev": row[3],
                "claims": {**claims, "user_hash": uhash},
                "jws": row[4] if include_jws else None}

    async def head(self) -> dict[str, Any] | None:
        row = await self._db.read(lambda c: c.execute(
            "SELECT rid, seq, ts FROM receipts ORDER BY seq DESC LIMIT 1").fetchone())
        return {"id": row[0], "seq": row[1], "ts": row[2]} if row else None

    async def _seq(self, rid: str) -> int | None:
        row = await self._db.read(lambda c: c.execute(
            "SELECT seq FROM receipts WHERE rid = ?", (rid,)).fetchone())
        return int(row[0]) if row else None

    async def verify(self, from_id: str | None = None, to_id: str | None = None,
                     max_rows: int = DEFAULT_VERIFY_MAX_ROWS) -> dict[str, Any]:
        """Re-hash the chain over [from_id, to_id] (`prev` links), check the claims and verify
        every JWS with the receipt key. Stops at the first bad receipt."""
        bounds: list[int] = []
        for rid, default in ((from_id, 0), (to_id, 2**62)):
            seq = default if rid is None else await self._seq(rid)
            if seq is None:
                return {"ok": False, "checked": 0, "first_bad": {"id": rid, "reason": "not_found"},
                        "truncated": False}
            bounds.append(seq)
        return await self._walk(bounds[0], bounds[1], max(1, max_rows))

    async def _walk(self, lo: int, hi: int, max_rows: int) -> dict[str, Any]:
        prev_row = await self._db.read(lambda c: c.execute(
            "SELECT jws FROM receipts WHERE seq < ? ORDER BY seq DESC LIMIT 1", (lo,)).fetchone())
        prev_jws: str | None = prev_row[0] if prev_row else None
        checked, cursor = 0, lo
        while checked < max_rows:
            rows = await self._db.read(_chunk_reader(cursor, hi, min(VERIFY_CHUNK,
                                                                    max_rows - checked)))
            if not rows:
                return {"ok": True, "checked": checked, "first_bad": None, "truncated": False}
            n, bad, prev_jws = await asyncio.to_thread(check_chunk, rows, prev_jws, self._jwks)
            checked += n
            if bad is not None:
                return {"ok": False, "checked": checked, "first_bad": bad, "truncated": False}
            cursor = rows[-1][0] + 1
        return {"ok": True, "checked": checked, "first_bad": None, "truncated": True}


def _chunk_reader(lo: int, hi: int, limit: int) -> Any:
    def read(conn: sqlite3.Connection) -> list[Row]:
        return conn.execute("SELECT seq, rid, jws, prev FROM receipts WHERE seq >= ? AND seq <= ? "
                            "ORDER BY seq LIMIT ?", (lo, hi, limit)).fetchall()
    return read
