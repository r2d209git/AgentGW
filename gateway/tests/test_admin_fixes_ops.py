"""Security review fixes owned by ops (docs/design/admin-console.md 'Security review fixes').

A2: repeated rate-limit hot reloads must never exhaust the memory backend (PoC
    secreview-tmp/p4/test_admin_core.py::test_d_rate_bucket_configs_exhausted).
A8: user_hash = HMAC-SHA256(install_salt, sub)[:32]; the salt lives in the metering DB; receipt
    views show the subject only as that hash.
"""

from __future__ import annotations

import hashlib
import hmac
from pathlib import Path
from typing import Any

import fakeredis

from aci_gateway.observability import Observability, user_hash
from aci_gateway.state import RedisStateStore
from aci_gateway.storage import Database
from conftest import Env, FakeClock, MakeEnv

SUB = "user-8f2c"


async def test_a2_repeated_rate_limit_edits_never_503(make_env: MakeEnv) -> None:
    """Ported PoC: 80 hot reloads of limits.rpm_per_user (the PoC hit 503 after 63)."""
    env: Env = make_env(from_file=True)
    manager: Any = env.app.state.config_manager
    first = await env.call_tool("reservation.search", {"date": "2026-12-24"})
    assert first.status_code == 200, first.text
    for i in range(80):
        limits = {**manager.editable()["limits"], "rpm_per_user": 100 + i,
                  "rpm_per_agent": 600 + i}
        await manager.apply({"limits": limits}, author="ed", comment=f"tune {i}",
                            if_match=manager.current().version_sha)
        env.clock.now += 61  # keep the per-user bucket from limiting the test itself
        resp = await env.call_tool("reservation.search", {"date": "2026-12-24"})
        assert resp.status_code == 200, f"edit {i + 1}: {resp.status_code} {resp.text[:120]}"
    assert env.app.state.observability.metrics.state_errors.value() == 0


async def test_a2_redis_has_no_per_config_limit() -> None:
    store = RedisStateStore(fakeredis.FakeAsyncRedis(), clock=FakeClock())
    for i in range(200):
        allowed, _retry, _remaining = await store.rate_limit(f"k{i}", 10 + i, 1.0)
        assert allowed
    await store.aclose()


def test_a8_install_salt_is_random_persistent_and_per_database(tmp_path: Path) -> None:
    first = Database(tmp_path / "a.db")
    salt = first.install_salt
    first.close()
    reopened = Database(tmp_path / "a.db")
    other = Database(tmp_path / "b.db")
    try:
        assert len(salt) == 32 and reopened.install_salt == salt  # created once, persisted
        assert other.install_salt != salt
    finally:
        reopened.close()
        other.close()


async def test_a8_hash_is_keyed_and_not_the_plain_sha256(make_env: MakeEnv) -> None:
    env = make_env()
    obs: Observability = env.app.state.observability
    salt = env.app.state.db.install_salt
    expected = hmac.new(salt, SUB.encode(), hashlib.sha256).hexdigest()[:32]
    assert obs.hash_user(SUB) == expected == user_hash(SUB, salt)
    assert expected[:12] != hashlib.sha256(SUB.encode()).hexdigest()[:12]
    await env.call_tool("reservation.cancel", {"reservation_id": "r-1"})
    narrow = env.token(scope="aci:read")
    await env.call_tool("reservation.cancel", {"reservation_id": "r-2"}, token=narrow)
    denied = (await obs.queries.events(kind="denied"))[0]
    assert denied["user_hash"] == expected
    item = (await obs.queries.receipts())["items"][0]
    assert item["user_hash"] == expected


async def test_a8_receipt_detail_hides_raw_subject(make_env: MakeEnv) -> None:
    env = make_env()
    obs: Observability = env.app.state.observability
    await env.call_tool("reservation.cancel", {"reservation_id": "r-1"})
    rid = (await obs.queries.receipts())["items"][0]["id"]
    viewer = await obs.queries.receipt(rid)
    assert viewer is not None and SUB not in str(viewer) and viewer["jws"] is None
    assert viewer["claims"]["user_hash"] == obs.hash_user(SUB)
    editor = await obs.queries.receipt(rid, include_jws=True)
    assert editor is not None and editor["jws"] is not None
    assert "user" not in editor["claims"]  # decoded claims stay hashed even for editors


def test_a8_old_unsalted_hashes_are_rehashed_on_open(tmp_path: Path) -> None:
    import sqlite3

    path = tmp_path / "old.db"
    db = Database(path)
    db.close()
    payload = "eyJ0b29sIjoieCIsInVzZXIiOiJ1In0"  # {"tool":"x","user":"u"}
    conn = sqlite3.connect(path)
    conn.execute("INSERT INTO receipts (rid, ts, jws, prev, tool, result, agent, user_hash, "
                 "price_krw) VALUES ('r1', 1, ?, NULL, 'x', 'ok', '', ?, 0)",
                 (f"e30.{payload}.c2ln", hashlib.sha256(b"u").hexdigest()[:12]))
    conn.commit()
    conn.close()
    db = Database(path)
    try:
        row = db._conn.execute("SELECT user_hash FROM receipts").fetchone()
        assert row[0] == user_hash("u", db.install_salt)
    finally:
        db.close()
