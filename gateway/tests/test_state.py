"""Behavioral StateStore suite run against both backends (memory + fakeredis with Lua)."""

from __future__ import annotations

import asyncio
import math
from collections.abc import AsyncIterator

import fakeredis
import pytest

from aci_gateway.state import (
    MemoryStateStore,
    RedisStateStore,
    StateConfig,
    StateStore,
    StateStoreError,
    StoredResponse,
    build_state_store,
)

T0 = 1_765_180_800.0


class Clock:
    def __init__(self) -> None:
        self.now = T0

    def __call__(self) -> float:
        return self.now


@pytest.fixture
def clock() -> Clock:
    return Clock()


@pytest.fixture(params=["memory", "redis"])
async def store(request: pytest.FixtureRequest, clock: Clock) -> AsyncIterator[StateStore]:
    if request.param == "memory":
        s: StateStore = MemoryStateStore(clock=clock)
    else:
        s = RedisStateStore(fakeredis.FakeAsyncRedis(), key_prefix="t:", clock=clock)
    assert isinstance(s, StateStore)
    yield s
    await s.aclose()


RESP = StoredResponse(200, (("content-type", "application/json"), ("x-a", "1")), b'{"ok":true}\x00')


async def test_rate_limit_bucket(store: StateStore, clock: Clock) -> None:
    for i in range(3):
        allowed, retry, remaining = await store.rate_limit("a", 3, 1.0)
        assert allowed and retry == 0 and remaining == pytest.approx(2 - i)
    allowed, retry, _ = await store.rate_limit("a", 3, 1.0)
    assert not allowed and retry == pytest.approx(1.0)
    assert (await store.rate_limit("b", 3, 1.0))[0]  # independent key
    clock.now += 1.5
    allowed, _, remaining = await store.rate_limit("a", 3, 1.0)
    assert allowed and remaining == pytest.approx(0.5)


async def test_rate_limit_never_satisfiable(store: StateStore) -> None:
    allowed, retry, _ = await store.rate_limit("a", 2, 1.0, cost=5)
    assert not allowed and math.isinf(retry)
    await store.rate_limit("z", 1, 0.0)
    allowed, retry, _ = await store.rate_limit("z", 1, 0.0)
    assert not allowed and math.isinf(retry)


async def test_nonce(store: StateStore, clock: Clock) -> None:
    assert await store.check_and_insert_nonce("sig:k:n1", 60)
    assert not await store.check_and_insert_nonce("sig:k:n1", 60)
    assert await store.check_and_insert_nonce("sig:k:n2", 60)


async def test_idempotency_lifecycle(store: StateStore) -> None:
    assert (await store.idem_begin("k", "fp", 100)).state == "new"
    assert (await store.idem_begin("k", "fp", 100)).state == "in_flight"
    assert (await store.idem_begin("k", "other", 100)).state == "conflict"
    await store.idem_complete("k", RESP, 100)
    done = await store.idem_begin("k", "fp", 100)
    assert done.state == "done" and done.response == RESP
    assert (await store.idem_begin("k", "other", 100)).state == "conflict"
    await store.idem_abort("k")  # no-op once done
    assert (await store.idem_begin("k", "fp", 100)).state == "done"


async def test_idempotency_abort_releases(store: StateStore) -> None:
    assert (await store.idem_begin("k", "fp", 100)).state == "new"
    await store.idem_abort("k")
    assert (await store.idem_begin("k", "fp", 100)).state == "new"
    await store.idem_abort("missing")


async def test_idem_complete_without_begin_is_fail_closed(store: StateStore) -> None:
    await store.idem_complete("k", RESP, 100)
    assert (await store.idem_begin("k", "fp", 100)).state == "conflict"


async def test_idem_concurrent_begin_single_owner(store: StateStore) -> None:
    results = await asyncio.gather(*(store.idem_begin("k", "fp", 100) for _ in range(20)))
    assert [r.state for r in results].count("new") == 1


async def test_consume_limit(store: StateStore) -> None:
    r = await store.consume_limit("j", 40, 100, 3, 600)
    assert (r.allowed, r.used_amount, r.used_count, r.reason) == (True, 40, 1, None)
    r = await store.consume_limit("j", 70, 100, 3, 600)
    assert (r.allowed, r.used_amount, r.used_count, r.reason) == (False, 40, 1, "max_amount")
    await store.consume_limit("j", 10, 100, 3, 600)
    await store.consume_limit("j", 10, 100, 3, 600)
    r = await store.consume_limit("j", 1, 100, 3, 600)
    assert (r.allowed, r.used_amount, r.used_count, r.reason) == (False, 60, 3, "max_uses")


async def test_consume_limit_unbounded(store: StateStore) -> None:
    for _ in range(5):
        r = await store.consume_limit("u", 1000, None, None, 60)
    assert r.allowed and r.used_amount == 5000 and r.used_count == 5


async def test_consume_limit_concurrent_never_overspends(store: StateStore) -> None:
    results = await asyncio.gather(
        *(store.consume_limit("c", 30, 100, None, 60) for _ in range(10))
    )
    assert sum(r.allowed for r in results) == 3


async def test_release_limit(store: StateStore) -> None:
    await store.consume_limit("r", 60, 100, 1, 600)
    assert not (await store.consume_limit("r", 10, 100, 1, 600)).allowed
    await store.release_limit("r", 60)
    r = await store.consume_limit("r", 100, 100, 1, 600)
    assert r.allowed and r.used_amount == 100 and r.used_count == 1
    await store.release_limit("r", 1000)  # floors at 0
    assert (await store.consume_limit("r", 1, 1, 1, 600)).used_amount == 1
    await store.release_limit("missing", 5)
    assert (await store.consume_limit("missing", 1, None, None, 60)).used_count == 1


async def test_memory_expiry(clock: Clock) -> None:
    store = MemoryStateStore(clock=clock)
    await store.idem_begin("k", "fp", 10)
    await store.consume_limit("j", 5, 5, None, 10)
    clock.now += 11
    assert (await store.idem_begin("k", "fp", 10)).state == "new"
    assert (await store.consume_limit("j", 5, 5, None, 10)).allowed


async def test_memory_ttl_never_shortened(clock: Clock) -> None:
    store = MemoryStateStore(clock=clock)
    await store.consume_limit("j", 5, 5, None, 100)
    await store.consume_limit("j", 0, 5, None, 1)
    clock.now += 50
    assert not (await store.consume_limit("j", 1, 5, None, 1)).allowed


DENIED = StoredResponse(403, (), b'{"error":"aci_limit_exceeded"}')
UNKNOWN = StoredResponse(504, (), b'{"error":"aci_upstream_outcome_unknown"}')


async def test_memory_full_global_map_evicts_only_denied(clock: Clock) -> None:
    """P2/N3: a full map gives way only by dropping 4xx (no side effect) entries."""
    store = MemoryStateStore(clock=clock, max_keys=4)
    for i in range(3):
        assert (await store.idem_begin(f"m{i}", "fp", 10, owner="mallory")).state == "new"
        await store.idem_complete(f"m{i}", DENIED, 10)
    assert (await store.idem_begin("b0", "fp", 10, owner="bob")).state == "new"
    # full: mallory (3 >= fair share 2) is refused, alice evicts mallory's oldest denied entry
    assert (await store.idem_begin("m3", "fp", 10, owner="mallory")).state == "quota"
    assert (await store.idem_begin("a0", "fp", 10, owner="alice")).state == "new"
    assert (await store.idem_begin("m1", "fp", 10, owner="mallory")).state == "done"
    clock.now += 11  # expired entries are purged to make room
    assert (await store.idem_begin("c", "fp", 10)).state == "new"


def test_n3_eviction_never_drops_success() -> None:
    """N3 (ported PoC test_n3_eviction_drops_done_success): success entries survive a full table."""
    from aci_gateway.state.idem_memory import IdemTable

    table = IdemTable(4)
    ok = StoredResponse(200, (), b'{"result":"bought"}')
    for owner, keys in (("victim", ("v1", "v2")), ("sybil-1", ("a1", "a2"))):
        for k in keys:
            assert table.begin(k, "fp", 1e9, owner, 1000, 0).state == "new"
            table.complete(k, ok, 1e9, 0)
    assert table.begin("x1", "fp", 1e9, "sybil-2", 1000, 0).state == "quota"  # fail closed
    again = table.begin("v1", "fp", 1e9, "victim", 1000, 0)
    assert again.state == "done" and again.response == ok  # replay, never re-execute


def test_n3_unknown_outcome_and_in_flight_never_evicted() -> None:
    from aci_gateway.state.idem_memory import IdemTable

    table = IdemTable(2)
    table.begin("u", "fp", 1e9, "a", 1000, 0)
    table.complete("u", UNKNOWN, 1e9, 0)
    table.begin("f", "fp", 1e9, "a", 1000, 0)  # in flight
    assert table.begin("z", "fp", 1e9, "b", 1000, 0).state == "quota"
    assert table.begin("u", "fp", 1e9, "a", 1000, 0).state == "done"
    assert table.begin("f", "fp", 1e9, "a", 1000, 0).state == "in_flight"


def test_n3_incremental_expiry_and_heap_compaction() -> None:
    from aci_gateway.state.idem_memory import IdemTable

    table = IdemTable(1000)
    for i in range(200):
        table.begin(f"k{i}", "fp", 10.0 + i, "o", 10_000, 0)
        table.complete(f"k{i}", DENIED, 500.0 + i, 0)  # re-scheduled: old heap items go stale
    assert len(table) == 200 and len(table._heap) <= 4 * 200 + 1
    table.begin("probe", "fp", 1e9, "o", 10_000, 600.0)  # expires k0..k100 lazily
    assert len(table) == 200 - 101 + 1
    assert table.owner_count("o") == len(table)
    with pytest.raises(ValueError):
        IdemTable(0)


async def test_memory_full_of_in_flight_is_quota_not_error(clock: Clock) -> None:
    store = MemoryStateStore(clock=clock, max_keys=2)
    await store.idem_begin("a", "fp", 10, owner="x")
    await store.idem_begin("b", "fp", 10, owner="x")
    assert (await store.idem_begin("c", "fp", 10, owner="y")).state == "quota"  # never evicts in_flight
    with pytest.raises(StateStoreError):
        await store.idem_complete("lost", RESP, 10)  # no room for a fail-closed tombstone


async def test_memory_config_bounds(clock: Clock) -> None:
    """A2: distinct rate-limit configs are LRU-evicted instead of failing; the config in use
    keeps its bucket state. Nonce caches are never evicted (a longer TTL is reused)."""
    store = MemoryStateStore(clock=clock)
    assert (await store.rate_limit("hot", 1, 0.001))[0] is True  # in-use config: drained
    for i in range(200):
        await store.rate_limit("k", 2 + i, 1.0)
        assert (await store.rate_limit("hot", 1, 0.001))[0] is False  # still drained, not reset
    assert (await store.rate_limit("k", 1000, 1.0))[0] is True
    assert len(store._buckets) <= 64
    for i in range(64):
        await store.check_and_insert_nonce("n", 10 + i)
    assert await store.check_and_insert_nonce("reused", 5) is True  # served by the 10s cache
    assert await store.check_and_insert_nonce("reused", 5) is False  # replay still detected
    with pytest.raises(StateStoreError):
        await store.check_and_insert_nonce("n", 1000)


async def test_redis_ttl_and_prefix(clock: Clock) -> None:
    client = fakeredis.FakeAsyncRedis()
    store = RedisStateStore(client, key_prefix="p:", clock=clock)
    await store.check_and_insert_nonce("x", 30)
    await store.consume_limit("j", 1, None, None, 100)
    await store.consume_limit("j", 1, None, None, 5)  # never shortened
    assert 0 < await client.ttl("p:nonce:x") <= 30
    assert 95 <= await client.ttl("p:limit:j") <= 100
    assert all(k.startswith(b"p:") for k in await client.keys("*"))


async def test_redis_invalid_args(clock: Clock) -> None:
    store = RedisStateStore(fakeredis.FakeAsyncRedis(), clock=clock)
    with pytest.raises(ValueError):
        await store.rate_limit("k", 0, 1.0)
    with pytest.raises(ValueError):
        await store.check_and_insert_nonce("k", 0)


async def test_redis_errors_are_state_store_errors(clock: Clock) -> None:
    server = fakeredis.FakeServer()
    server.connected = False
    store = RedisStateStore(fakeredis.FakeAsyncRedis(server=server), clock=clock)
    with pytest.raises(StateStoreError):
        await store.rate_limit("k", 1, 1.0)
    with pytest.raises(StateStoreError):
        await store.check_and_insert_nonce("k", 10)


def test_state_config_and_factory() -> None:
    assert StateConfig().backend == "memory" and StateConfig().key_prefix == "aci:"
    with pytest.raises(ValueError):
        StateConfig(backend="redis")
    with pytest.raises(ValueError):
        StateConfig(backend="memcached")  # type: ignore[arg-type]
    assert isinstance(build_state_store(StateConfig()), MemoryStateStore)
    redis_store = build_state_store(StateConfig(backend="redis", redis_url="redis://localhost:6399/0"))
    assert isinstance(redis_store, RedisStateStore)


async def test_rpm_limiter_on_store(clock: Clock) -> None:
    from aci_gateway.errors import AciError
    from aci_gateway.ratelimit import RpmLimiter

    store = MemoryStateStore(clock=clock)
    agent = RpmLimiter(store, 2, "agent")
    user = RpmLimiter(store, 2, "user")
    await agent.check("x")
    await agent.check("x")
    await user.check("x")  # separate namespace from the agent bucket
    with pytest.raises(AciError) as exc:
        await agent.check("x")
    assert exc.value.status == 429
    clock.now += 30
    await agent.check("x")


def test_nonce_capacity_sizing() -> None:
    """R8: capacity covers every agent's full RPM budget over the TTL, within floor/ceiling."""
    from aci_gateway.state import nonce_capacity

    assert nonce_capacity(600, 1, 120) == 100_000  # floor
    assert nonce_capacity(600, 100, 120) == (600 + 1200) * 100
    assert nonce_capacity(10_000, 10_000, 3600) == 5_000_000  # ceiling
    assert nonce_capacity(600, 0, 120) == 100_000


async def test_sized_store_one_agent_cannot_exhaust_others(clock: Clock) -> None:
    """R8: with the agent limit applied first, a flooding agent stays inside its share."""
    from aci_gateway.errors import AciError
    from aci_gateway.ratelimit import RpmLimiter

    store = build_state_store(StateConfig(), clock, max_nonces=30)
    limiter = RpmLimiter(store, 10, "agent")
    accepted = 0
    for i in range(1000):  # flood: only rpm-limited requests reach nonce insertion
        try:
            await limiter.check("flooder")
        except AciError:
            continue
        accepted += await store.check_and_insert_nonce(f"sig:flooder:{i}", 120)
    assert accepted == 10
    assert await store.check_and_insert_nonce("sig:honest:n1", 120)


# --- phase-2 review P2 / P8 ------------------------------------------------------------------------


async def test_idem_quota_per_owner(store: StateStore) -> None:
    """P2: per-owner cap; existing keys still resolve; other owners and owner-less calls unaffected."""
    for i in range(3):
        assert (await store.idem_begin(f"m{i}", "fp", 100, owner="mallory", max_per_owner=3)).state == "new"
    assert (await store.idem_begin("m3", "fp", 100, owner="mallory", max_per_owner=3)).state == "quota"
    assert (await store.idem_begin("m0", "fp", 100, owner="mallory", max_per_owner=3)).state == "in_flight"
    assert (await store.idem_begin("a0", "fp", 100, owner="alice", max_per_owner=3)).state == "new"
    assert (await store.idem_begin("n0", "fp", 100)).state == "new"
    await store.idem_abort("m0")  # abort frees a slot
    assert (await store.idem_begin("m3", "fp", 100, owner="mallory", max_per_owner=3)).state == "new"
    await store.idem_complete("m1", RESP, 100)  # completed keys still count
    assert (await store.idem_begin("m4", "fp", 100, owner="mallory", max_per_owner=3)).state == "quota"


async def test_idem_quota_frees_after_expiry(store: StateStore, clock: Clock) -> None:
    assert (await store.idem_begin("k1", "fp", 5, owner="o", max_per_owner=1)).state == "new"
    assert (await store.idem_begin("k2", "fp", 5, owner="o", max_per_owner=1)).state == "quota"
    clock.now += 6
    if isinstance(store, RedisStateStore):  # Redis key TTLs run on server time
        await store._r.delete("t:idem:k1")
    assert (await store.idem_begin("k2", "fp", 5, owner="o", max_per_owner=1)).state == "new"


async def test_memory_idem_ttls_are_independent(clock: Clock) -> None:
    """P8: begin ttl bounds the in-flight entry; complete ttl alone governs the done entry."""
    store = MemoryStateStore(clock=clock)
    await store.idem_begin("k", "fp", 5)
    clock.now += 6
    assert (await store.idem_begin("k", "fp", 5)).state == "new"  # stale in-flight expired
    await store.idem_complete("k", RESP, 100)
    clock.now += 50  # well past the begin ttl
    assert (await store.idem_begin("k", "fp", 5)).state == "done"
    clock.now += 51
    assert (await store.idem_begin("k", "fp", 5)).state == "new"


async def test_redis_idem_ttls_are_independent(clock: Clock) -> None:
    """P8: Redis entry + owner index get the begin ttl, then the complete ttl."""
    client = fakeredis.FakeAsyncRedis()
    store = RedisStateStore(client, key_prefix="p:", clock=clock)
    await store.idem_begin("k", "fp", 300, owner="u")
    assert 0 < await client.ttl("p:idem:k") <= 300
    assert await client.zscore("p:idemown:u", "p:idem:k") == pytest.approx(T0 + 300)
    await store.idem_complete("k", RESP, 86_400)
    assert 86_000 < await client.ttl("p:idem:k") <= 86_400
    assert 86_000 < await client.ttl("p:idemown:u") <= 86_400
    assert await client.zscore("p:idemown:u", "p:idem:k") == pytest.approx(T0 + 86_400)
    await store.idem_begin("x", "fp", 300, owner="u")
    await store.idem_abort("x")
    assert await client.zscore("p:idemown:u", "p:idem:x") is None


async def test_memory_limit_map_full_fails_closed(clock: Clock) -> None:
    store = MemoryStateStore(clock=clock, max_keys=1)
    await store.consume_limit("a", 1, None, None, 10)
    with pytest.raises(StateStoreError):
        await store.consume_limit("b", 1, None, None, 10)
    clock.now += 11  # expired entries are purged to make room
    assert (await store.consume_limit("b", 1, None, None, 10)).allowed
