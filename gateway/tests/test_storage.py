"""Database: writes off the event loop, receipt hash-chain ordering under concurrency."""

from __future__ import annotations

import asyncio
import hashlib
import sqlite3
import threading
from pathlib import Path

import pytest

from aci_gateway.config import MeteringConfig
from aci_gateway.metering import STATUS_DENIED, STATUS_OK, UsageMeter
from aci_gateway.storage import Database, ReceiptRow, UsageRecord


def _h(s: str) -> str:
    return hashlib.sha256(s.encode()).hexdigest()


def _builder(tag: str, seen_threads: set[str] | None = None):  # type: ignore[no-untyped-def]
    def build(last: str | None) -> ReceiptRow:
        if seen_threads is not None:
            seen_threads.add(threading.current_thread().name)
        prev = _h(last) if last else None
        return ReceiptRow(f"r-{tag}", 1, f"jws-{tag}", prev)
    return build


@pytest.fixture(params=["memory", "file"])
def db(request: pytest.FixtureRequest, tmp_path: Path):  # type: ignore[no-untyped-def]
    d = Database(":memory:" if request.param == "memory" else tmp_path / "sub" / "aci.db")
    yield d
    d.close()


async def test_concurrent_receipts_form_one_chain(db: Database) -> None:
    threads: set[str] = set()
    rows = await asyncio.gather(*(db.append_receipt(_builder(str(i), threads)) for i in range(50)))
    assert len({r.rid for r in rows}) == 50
    stored = db.list_receipts()
    assert stored[0][2] is None
    for (_, prev_jws, _), (_, _, prev) in zip(stored, stored[1:], strict=False):
        assert prev == _h(prev_jws)  # every link points at its predecessor
    assert db.last_receipt_jws() == stored[-1][1]
    assert threads and all(t.startswith("aci-sqlite") for t in threads)  # never on the loop thread


async def test_concurrent_receipts_across_threads_and_loops(tmp_path: Path) -> None:
    db = Database(tmp_path / "aci.db")

    def worker(n: int) -> None:
        async def run() -> None:
            await asyncio.gather(*(db.append_receipt(_builder(f"{n}-{i}")) for i in range(10)))
        asyncio.run(run())

    ts = [threading.Thread(target=worker, args=(n,)) for n in range(4)]
    for t in ts:
        t.start()
    for t in ts:
        t.join()
    stored = db.list_receipts()
    assert len(stored) == 40
    assert all(b[2] == _h(a[1]) for a, b in zip(stored, stored[1:], strict=False))
    db.close()


async def test_builder_error_inserts_nothing(db: Database) -> None:
    def boom(_last: str | None) -> ReceiptRow:
        raise RuntimeError("sign failed")

    with pytest.raises(RuntimeError):
        await db.append_receipt(boom)
    assert db.list_receipts() == []
    assert db.last_receipt_jws() is None


async def test_concurrent_usage_metering(db: Database) -> None:
    meter = UsageMeter(MeteringConfig(price_krw={"s": 100}), db, lambda: 1000.0)
    kw = {"agent": "a", "user": "u", "tool": "t", "scope": "s", "request_id": "r"}
    recs = await asyncio.gather(
        *(meter.record(status=STATUS_OK if i % 2 else STATUS_DENIED, **kw) for i in range(40))
    )
    stored = db.list_usage()
    assert len(stored) == 40 and {r.id for r in stored} == {r.id for r in recs}
    assert sum(r.price_krw for r in stored) == 20 * 100


async def test_insert_usage_duplicate_id_raises(db: Database) -> None:
    rec = UsageRecord("u1", 1, "a", "u", "t", "s", "tool_call", 0, "ok", "r")
    await db.insert_usage(rec)
    with pytest.raises(sqlite3.IntegrityError):  # propagates from the writer thread
        await db.insert_usage(rec)


async def test_chain_is_linear_across_processes_sharing_the_file(tmp_path: Path) -> None:
    """R10: two Database objects (= two processes) on one file never fork the chain."""
    path = tmp_path / "shared.db"
    a, b = Database(path), Database(path)
    try:
        await asyncio.gather(
            *(db.append_receipt(_builder(f"{n}-{i}")) for i in range(15) for n, db in (("a", a), ("b", b)))
        )
        stored = a.list_receipts()
        assert len(stored) == 30
        prevs = [p for _, _, p in stored]
        assert len(set(prevs)) == len(prevs)  # no two receipts share a predecessor
        assert all(y[2] == _h(x[1]) for x, y in zip(stored, stored[1:], strict=False))
    finally:
        a.close()
        b.close()


async def test_unique_prev_rejects_fork(db: Database) -> None:
    """R10: a second receipt claiming the same prev is rejected and rolled back."""
    await db.append_receipt(_builder("root"))
    first = await db.append_receipt(_builder("one"))

    def fork(_last: str | None) -> ReceiptRow:
        return ReceiptRow("r-fork", 1, "jws-fork", first.prev)  # reuses an existing link

    with pytest.raises(sqlite3.IntegrityError):
        await db.append_receipt(fork)
    assert [r for r, _, _ in db.list_receipts()] == ["r-root", "r-one"]
    assert (await db.append_receipt(_builder("two"))).prev == _h("jws-one")  # txn was rolled back


def test_billing_constants() -> None:
    """R9: classification constants used by tool_call (gateway)."""
    from aci_gateway.metering import BILLABLE_JSONRPC_CODES, DEFAULT_BILLABLE_HTTP_STATUS

    assert DEFAULT_BILLABLE_HTTP_STATUS == frozenset({400, 404, 409, 422})
    assert {401, 403, 429, 500}.isdisjoint(DEFAULT_BILLABLE_HTTP_STATUS)
    assert BILLABLE_JSONRPC_CODES == frozenset({-32602})


async def test_receipt_failed_is_not_billed(db: Database) -> None:
    from aci_gateway.metering import BILLABLE_STATUSES, STATUS_RECEIPT_FAILED

    assert STATUS_RECEIPT_FAILED not in BILLABLE_STATUSES
    meter = UsageMeter(MeteringConfig(price_krw={"s": 100}), db, lambda: 1.0)
    rec = await meter.record(
        agent="a", user="u", tool="t", scope="s", status=STATUS_RECEIPT_FAILED, request_id="r"
    )
    assert rec.price_krw == 0 and db.list_usage()[0].status == "receipt_failed"
