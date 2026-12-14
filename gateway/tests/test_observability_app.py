"""Phase 4 observability end-to-end: requests through the wired app feed metrics, events,
queries (usage, receipts + chain verification, agents, directories, state health)."""

from __future__ import annotations

import sqlite3
from typing import Any

import fakeredis
import httpx
import pytest

from aci_gateway.directory import DirectoryUnavailable, HttpKeyDirectoryFetcher
from aci_gateway.directory_sig import DirectoryConfig
from aci_gateway.config import GatewayConfig
from aci_gateway.observability import Observability, ObservabilityConfig, alarm, user_hash
from aci_gateway.observability.event_store import EventStore
from aci_gateway.state import MemoryStateStore, RedisStateStore, check_worker_safety
from aci_gateway.storage import Database
from conftest import FakeClock, Keys, MakeEnv, base_config

ARGS_CANCEL = {"reservation_id": "r-1"}
ARGS_TOO_EXPENSIVE = {"date": "2026-12-24", "party_size": 2, "deposit": 10**9}
REDIS = {"backend": "redis", "redis_url": "redis://localhost:6379/0"}


def _obs(env: Any) -> Observability:
    obs = env.app.state.observability
    assert isinstance(obs, Observability)
    return obs


async def _flush(db: Database) -> None:
    """Wait until fire-and-forget writes queued on the single writer thread have run."""
    await db.read(lambda c: None)


async def test_requests_feed_metrics_and_agents(make_env: MakeEnv) -> None:
    env = make_env()
    obs = _obs(env)
    assert (await env.call_tool("reservation.search", {"date": "d"})).status_code == 200
    assert (await env.rpc("ping")).status_code == 200
    m = obs.metrics
    assert m.requests.value(tool="reservation.search", result="ok", code="ok") == 1
    assert m.requests.value(tool="none", result="ok", code="ok") == 1
    assert m.upstream.value(outcome="ok") == 1
    agents = await obs.queries.agents()
    assert agents[0]["agent"] == "https://agent.example" and agents[0]["requests_24h"] == 2
    assert agents[0]["tool_calls_24h"] == 1
    text = m.registry.render()
    assert 'aci_build_info{version="' in text and "aci_config_version_info{sha=" in text


async def test_denials_are_counted_with_reason_and_hashed_user(make_env: MakeEnv) -> None:
    env = make_env()
    obs = _obs(env)
    narrow = env.token(scope="aci:read")
    resp = await env.call_tool("reservation.cancel", ARGS_CANCEL, token=narrow)
    assert resp.status_code == 403
    assert obs.metrics.denials.value(reason="scope") == 1
    assert obs.metrics.requests.value(tool="reservation.cancel", result="denied",
                                      code="aci_insufficient_scope") == 1
    events = await obs.queries.events(kind="denied")
    assert events[0]["user_hash"] == obs.hash_user("user-8f2c")
    assert "user-8f2c" not in str(events)
    bad = await env.rpc("ping", token="not-a-jwt")
    assert bad.status_code == 401 and obs.metrics.denials.value(reason="token") == 1


async def test_rpc_errors_and_overview(make_env: MakeEnv) -> None:
    env = make_env()
    obs = _obs(env)
    resp = await env.rpc("no/such/method")
    assert resp.json()["error"]["code"] == -32601
    assert obs.metrics.requests.value(tool="none", result="error",
                                      code="rpc_method_not_found") == 1
    await env.call_tool("reservation.search", {"date": "d"})
    ov = await obs.queries.overview()
    assert ov["req_per_s"]["1h"] > 0 and ov["error_pct_1h"] == 50.0
    assert ov["top_tools"] == [{"tool": "reservation.search", "calls": 1}]
    assert ov["state"]["backend"] == "memory" and ov["state"]["ok"] is True
    assert ov["upstream"]["ok"] == 1 and ov["receipt_head"] is None
    assert ov["config_sha"] == obs.config_sha and ov["alarms_24h"] == 0


async def _receipts_fixture(env: Any) -> None:
    for i in range(3):
        resp = await env.call_tool("reservation.cancel", {"reservation_id": f"r-{i}"})
        assert resp.status_code == 200 and "ACI-Receipt" in resp.headers
    denied = await env.call_tool("reservation.create", ARGS_TOO_EXPENSIVE)
    assert denied.status_code == 403 and denied.json()["error"] == "aci_limit_exceeded"


async def test_receipts_listing_and_detail(make_env: MakeEnv) -> None:
    env = make_env()
    obs = _obs(env)
    await _receipts_fixture(env)
    assert obs.metrics.receipts.value(result="issued") == 3
    assert obs.metrics.receipts.value(result="denied") == 1
    assert obs.metrics.denials.value(reason="limit") == 1
    page = await obs.queries.receipts(limit=2)
    assert len(page["items"]) == 2 and page["next_cursor"] is not None
    rest = await obs.queries.receipts(cursor=page["next_cursor"], limit=10)
    assert len(rest["items"]) == 2 and rest["next_cursor"] is None
    only_denied = await obs.queries.receipts(result="denied")
    assert [r["tool"] for r in only_denied["items"]] == ["reservation.create"]
    assert only_denied["items"][0]["user_hash"] == obs.hash_user("user-8f2c")
    one = await obs.queries.receipt(page["items"][0]["id"])
    assert one is not None and one["claims"]["rid"] == one["id"] and one["jws"] is None
    assert "user" not in one["claims"]  # A8: raw sub never shown in the detail view
    assert one["claims"]["user_hash"] == obs.hash_user("user-8f2c")
    assert "user-8f2c" not in str(one)
    full = await obs.queries.receipt(page["items"][0]["id"], include_jws=True)
    assert full is not None and full["jws"].count(".") == 2  # editors only (admin API gate)
    assert await obs.queries.receipt("rcpt_missing") is None
    assert (await obs.queries.overview())["receipt_head"]["id"] == page["items"][0]["id"]
    with pytest.raises(ValueError):
        await obs.queries.receipts(cursor="abc")
    with pytest.raises(ValueError):
        await obs.queries.receipts(result="maybe")


async def test_receipt_chain_verification(make_env: MakeEnv) -> None:
    env = make_env()
    obs, db = _obs(env), env.app.state.db
    await _receipts_fixture(env)
    ids = [r["id"] for r in reversed((await obs.queries.receipts())["items"])]
    assert await obs.queries.verify_receipts() == {"ok": True, "checked": 4, "first_bad": None,
                                                   "truncated": False}
    assert (await obs.queries.verify_receipts(ids[1], ids[2]))["checked"] == 2
    trunc = await obs.queries.verify_receipts(max_rows=2)
    assert trunc["truncated"] is True and trunc["checked"] == 2
    missing = await obs.queries.verify_receipts(from_id="rcpt_nope")
    assert missing["first_bad"] == {"id": "rcpt_nope", "reason": "not_found"}

    def flip_signature(conn: sqlite3.Connection) -> None:
        jws = conn.execute("SELECT jws FROM receipts WHERE rid = ?", (ids[2],)).fetchone()[0]
        head, payload, sig = jws.split(".")
        sig = ("A" if sig[0] != "A" else "B") + sig[1:]
        conn.execute("UPDATE receipts SET jws = ? WHERE rid = ?",
                     (f"{head}.{payload}.{sig}", ids[2]))

    await db.read(flip_signature)
    bad = await obs.queries.verify_receipts()
    assert bad["ok"] is False and bad["first_bad"] == {"id": ids[2], "reason": "signature_invalid"}
    await db.read(lambda c: c.execute("UPDATE receipts SET prev = 'x' WHERE rid = ?", (ids[1],)))
    assert (await obs.queries.verify_receipts())["first_bad"] == {"id": ids[1],
                                                                   "reason": "prev_mismatch"}


async def test_usage_aggregates(make_env: MakeEnv) -> None:
    env = make_env()
    obs = _obs(env)
    await env.call_tool("reservation.search", {"date": "d"})
    await env.call_tool("reservation.search", {"date": "d"})
    await env.call_tool("reservation.cancel", ARGS_CANCEL)
    by_tool = await obs.queries.usage(group_by="tool")
    assert by_tool[0] == {"key": "reservation.search", "calls": 2, "billable_calls": 2,
                          "price_krw": 0}
    assert {r["key"] for r in await obs.queries.usage(group_by="result")} == {"ok"}
    days = await obs.queries.usage(group_by="day")
    assert len(days) == 1 and days[0]["calls"] == 3
    assert (await obs.queries.usage(group_by="agent"))[0]["key"] == "https://agent.example"
    assert await obs.queries.usage(from_ts=0, to_ts=10) == []
    for kwargs in ({"group_by": "user"}, {"from_ts": 10, "to_ts": 0}):
        with pytest.raises(ValueError):
            await obs.queries.usage(**kwargs)


async def test_alarm_events_are_persisted_and_merged(make_env: MakeEnv) -> None:
    env = make_env()
    obs, db = _obs(env), env.app.state.db
    obs.on_alarm("receipt_failed", "boom", tool="t", agent="a", user="raw-user")
    obs.config_change(author="platform", action="apply", before_sha="a", after_sha="b")
    await _flush(db)
    rows = await db.read(lambda c: c.execute("SELECT kind, user_hash FROM admin_events "
                                             "ORDER BY id").fetchall())
    assert rows == [("alarm", obs.hash_user("raw-user")), ("config_change", None)]
    restarted = Observability(clock=env.clock, db=db)  # empty ring: events come from sqlite
    merged = await restarted.queries.events()
    assert [e["kind"] for e in merged] == ["config_change", "alarm"]
    assert await restarted.queries.events(kind="denied") == []
    assert (await restarted.queries.overview())["alarms_24h"] == 1
    assert await restarted.queries.events(since_id=merged[0]["id"]) == []


async def test_event_retention_purge(tmp_path: Any) -> None:
    clock = FakeClock()
    db = Database(tmp_path / "e.db")
    obs = Observability(ObservabilityConfig(event_retention_days=1), clock=clock, db=db)
    store = EventStore(db, clock=clock, retention_days=1)
    try:
        obs.on_alarm("metering_failed", "old", tool=None, agent=None, user=None)
        await _flush(db)
        clock.now += 2 * 86_400
        await obs.start()  # purges expired events
        assert await store.count_since("alarm", 0) == 0
        await obs.stop()
    finally:
        db.close()
    store.persist(obs.events.recent()[0])  # writer shut down: dropped and logged, no raise


async def test_receipt_columns_are_backfilled_for_old_databases(tmp_path: Any) -> None:
    path = tmp_path / "old.db"
    conn = sqlite3.connect(path)
    conn.executescript("CREATE TABLE receipts (seq INTEGER PRIMARY KEY AUTOINCREMENT, "
                       "rid TEXT NOT NULL UNIQUE, ts INTEGER NOT NULL, jws TEXT NOT NULL, "
                       "prev TEXT);"
                       "INSERT INTO receipts (rid, ts, jws, prev) VALUES "
                       "('rcpt_1', 1, 'e30.eyJ0b29sIjoieCIsInVzZXIiOiJ1In0.c2ln', NULL);")
    conn.commit()
    conn.close()
    db = Database(path)
    try:
        row = await db.read(lambda c: c.execute(
            "SELECT tool, result, user_hash, price_krw FROM receipts").fetchone())
        assert row == ("x", "ok", user_hash("u", db.install_salt), 0)
    finally:
        db.close()


def _directory_fetcher(clock: FakeClock) -> HttpKeyDirectoryFetcher:
    key = {"kty": "OKP", "crv": "Ed25519", "x": "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"}

    def handler(req: httpx.Request) -> httpx.Response:
        if req.url.path == "/gone":
            return httpx.Response(404)
        return httpx.Response(200, json={"keys": [key]}, headers={"cache-control": "max-age=120"})

    async def resolve(_host: str, _port: int) -> list[str]:
        return ["93.184.216.34"]

    return HttpKeyDirectoryFetcher(
        httpx.AsyncClient(transport=httpx.MockTransport(handler)), clock=clock,
        resolver=resolve, directory=DirectoryConfig(require_signed_response=False))


async def test_directory_snapshot_and_reconfigure() -> None:
    clock = FakeClock()
    fetcher = _directory_fetcher(clock)
    obs = Observability(clock=clock, fetcher=fetcher)
    ok_url, gone_url = "https://a.example/dir", "https://a.example/gone"
    hooks_token = __import__("aci_gateway.observability.hooks", fromlist=["bind"]).bind(obs)
    await fetcher.fetch(ok_url)
    await fetcher.fetch(ok_url)
    with pytest.raises(DirectoryUnavailable):
        await fetcher.fetch(gone_url)
    fetcher.mark_verified(ok_url)
    assert obs.metrics.directory.value(outcome="fetched") == 1
    assert obs.metrics.directory.value(outcome="hit") == 1
    assert obs.metrics.directory.value(outcome="gone") == 1
    snap = {row["url"]: row for row in obs.queries.directories()}
    ok = snap[ok_url]
    assert len(ok["verified_keys"]) == 1 and ok["stale"] is False
    assert ok["refresh_privileged"] is True and ok["last_fetch"] == clock.now
    assert ok["expires_at"] == clock.now + 120 and ok["last_error"] is None
    assert snap[gone_url]["verified_keys"] == [] and "gone" in snap[gone_url]["last_error"]
    fetcher.reconfigure(DirectoryConfig(require_signed_response=False))  # unchanged: kept
    assert len(fetcher.snapshot()[0]["verified_keys"]) == 1
    fetcher.reconfigure(DirectoryConfig())  # signatures now required: cache dropped
    assert all(r["verified_keys"] == [] for r in fetcher.snapshot())
    with pytest.raises(DirectoryUnavailable):  # unsigned response is now refused
        await fetcher.fetch(ok_url)
    assert obs.metrics.directory.value(outcome="unsigned") == 1
    __import__("aci_gateway.observability.hooks", fromlist=["unbind"]).unbind(hooks_token)


async def test_state_health_variants() -> None:
    server = fakeredis.FakeServer()
    redis_store = RedisStateStore(fakeredis.FakeAsyncRedis(server=server), clock=FakeClock())
    await redis_store.check_and_insert_nonce("n", 60)
    healthy = await Observability(store=redis_store).queries.state_health()
    assert healthy["backend"] == "redis" and healthy["ok"] and healthy["keys"]["db_total"] == 1
    server.connected = False
    down = await redis_store.health()
    assert down["ok"] is False and down["ping_ms"] is None
    memory = await Observability(store=MemoryStateStore()).queries.state_health()
    assert memory["keys"]["idempotency"] == 0
    assert (await Observability().queries.state_health())["ok"] is None

    class Exploding:
        backend = "custom"

        async def health(self) -> dict[str, Any]:
            raise ConnectionError("down")

    broken = await Observability(store=Exploding()).queries.state_health()
    assert broken == {"backend": "custom", "ok": False, "ping_ms": None, "keys": None,
                      "error": "ConnectionError"}


async def test_timeseries_query_through_app(make_env: MakeEnv) -> None:
    env = make_env()
    obs = _obs(env)
    await env.call_tool("reservation.search", {"date": "d"})
    points = obs.queries.timeseries("requests", "1h")
    assert points[-1]["value"] == 1 and points[-1]["labels"] == {}
    with pytest.raises(ValueError):
        obs.queries.timeseries("requests", "1y")


def test_workers_refused_with_extra_listeners(tmp_path: Any, keys: Keys) -> None:
    def plugins(c: dict[str, Any]) -> None:
        c["plugins"] = {"admin": {}}
        c["state"] = REDIS

    def metrics(c: dict[str, Any]) -> None:
        c["observability"] = {"metrics_bind": "127.0.0.1:9102"}
        c["state"] = REDIS

    for override, needle in ((plugins, "plugins run an extra listener"),
                             (metrics, "metrics_bind runs an extra listener")):
        raw = base_config(tmp_path, keys)
        override(raw)
        cfg = GatewayConfig.model_validate(raw)
        with pytest.raises(ValueError, match=needle):
            check_worker_safety(cfg, workers=2)
        check_worker_safety(cfg, workers=1)


async def test_lifespan_alarm_is_recorded(make_env: MakeEnv) -> None:
    obs = _obs(make_env())
    await obs.start()  # binds the contextvar for lifespan-time work (drain alarms)
    alarm("detached_cancelled", "cancelled at shutdown")
    assert obs.metrics.alarms.value(kind="detached_cancelled") == 1
    await obs.stop()
