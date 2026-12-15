"""Phase 4 observability: receipt check reasons, agent tracker bounds, event store filters."""

from __future__ import annotations

from agentgw.observability import Observability
from conftest import FakeClock


# -- receipt checks / agent tracker / event store filters ------------------------------------


def test_receipt_check_reasons() -> None:
    import agentgw_core

    from agentgw.observability.receipt_queries import check_chunk

    key = agentgw_core.generate_ed25519_jwk()

    def sign(claims: str, typ: str = "aci-receipt+jwt") -> str:
        return agentgw_core.jws_sign(claims.encode(), key, typ)

    good = sign('{"rid":"r1","prev":null}')
    assert check_chunk([(1, "r1", good, None)], None, None) == (1, None, good)
    assert check_chunk([(1, "r1", sign('{"rid":"r1"}', "jwt"), None)], None, None)[1] == {
        "id": "r1", "reason": "typ_invalid"}
    assert check_chunk([(1, "r9", good, None)], None, None)[1]["reason"] == "claims_mismatch"


def test_agent_tracker_is_bounded_and_expires_minutes() -> None:
    from agentgw.observability.agents import AgentTracker

    clock = FakeClock()
    tracker = AgentTracker(clock, max_agents=2)
    for name in ("a", "b", "c"):
        tracker.seen(name, None, None)
    assert [r["agent"] for r in tracker.snapshot()] == ["c", "b"]
    clock.now += 2 * 86_400
    tracker.seen("c", "https://c/dir", "k")
    rec = tracker.snapshot()[0]
    assert rec["requests_24h"] == 1 and rec["directory_url"] == "https://c/dir"


async def test_event_store_filters(tmp_path: object) -> None:
    from pathlib import Path

    from agentgw.storage import Database

    clock = FakeClock()
    db = Database(Path(str(tmp_path)) / "ev.db")
    obs = Observability(clock=clock, db=db)
    try:
        obs.on_alarm("receipt_failed", "a", tool=None, agent=None, user=None)
        obs.config_change(author="x", action="rollback", before_sha="1", after_sha="2")
        obs.events.record("denied", "c", "ring only")
        await db.read(lambda c: None)
        store = obs.event_store
        assert store is not None
        store.persist(obs.events.recent(kind="denied")[0])  # non-persisted kind: ignored
        crit = await store.list(severity="critical")
        assert [e.kind for e in crit] == ["alarm"]
        assert [e.kind for e in await store.list(kind="config_change")] == ["config_change"]
        merged = await obs.queries.events(severity="info")
        assert [e["kind"] for e in merged] == ["denied", "config_change"]
    finally:
        db.close()


def test_config_change_carries_audit_head_and_metric() -> None:
    """A3 (gateway) support: head {id, hash} in the persisted event + agentgw_config_audit_head."""
    obs = Observability(clock=FakeClock())
    obs.config_change(author="ed", action="apply", before_sha="a", after_sha="b",
                      comment="x" * 600, audit_head={"id": 7, "hash": "f" * 64})
    event = obs.events.recent(kind="config_change")[0]
    assert f"[audit_head id=7 hash={'f' * 64}]" in event.message
    assert 'agentgw_config_audit_head{id="7"} 7' in obs.metrics.registry.render()
    obs.config_change(author="ed", action="rollback", before_sha="b", after_sha="a")
    assert "audit_head" not in obs.events.recent(kind="config_change")[0].message
