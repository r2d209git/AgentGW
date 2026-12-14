"""create_app wired to a shared Redis StateStore (fakeredis): multi-instance behavior."""

from __future__ import annotations

from collections.abc import Callable
from pathlib import Path
from typing import Any

import fakeredis
import httpx

from aci_gateway.app import create_app
from aci_gateway.config import GatewayConfig
from aci_gateway.state import RedisStateStore
from conftest import (
    BASE_URL,
    DIRECTORY_URL,
    Env,
    FakeCiba,
    FakeClock,
    Keys,
    StaticFetcher,
    base_config,
    default_upstream,
    jwks_of,
)


def _instance(
    tmp_path: Path, keys: Keys, server: fakeredis.FakeServer, clock: FakeClock,
    overrides: Callable[[dict[str, Any]], None] | None = None,
) -> Env:
    tmp_path.mkdir(parents=True, exist_ok=True)
    raw = base_config(tmp_path, keys)
    if overrides:
        overrides(raw)
    cfg = GatewayConfig.model_validate(raw)
    store = RedisStateStore(fakeredis.FakeAsyncRedis(server=server), clock=clock)
    fetcher = StaticFetcher({DIRECTORY_URL: jwks_of(keys.agent)})
    up = httpx.AsyncClient(transport=httpx.MockTransport(default_upstream))
    ciba = FakeCiba()
    app = create_app(cfg, http_client=up, directory_fetcher=fetcher, clock=clock,
                     state_store=store, ciba_client=ciba)
    client = httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url=BASE_URL)
    return Env(client, app, keys, clock, fetcher, [], ciba, store)  # type: ignore[arg-type]


async def test_nonce_replay_detected_across_instances(tmp_path: Path, keys: Keys) -> None:
    server, clock = fakeredis.FakeServer(), FakeClock()
    a = _instance(tmp_path / "a", keys, server, clock)
    b = _instance(tmp_path / "b", keys, server, clock)
    assert (await a.rpc("ping", nonce="n-shared")).status_code == 200
    replay = await b.rpc("ping", nonce="n-shared")
    assert replay.status_code == 401 and replay.json()["error"] == "aci_signature_replay"


async def test_user_rate_limit_shared_across_instances(tmp_path: Path, keys: Keys) -> None:
    server, clock = fakeredis.FakeServer(), FakeClock()

    def limit(c: dict[str, Any]) -> None:
        c["limits"].update(rpm_per_user=2)

    a = _instance(tmp_path / "a", keys, server, clock, limit)
    b = _instance(tmp_path / "b", keys, server, clock, limit)
    assert (await a.rpc("ping")).status_code == 200
    assert (await b.rpc("ping")).status_code == 200
    resp = await a.rpc("ping")
    assert resp.status_code == 429 and resp.json()["error"] == "aci_rate_limited"
    clock.now += 60
    assert (await b.rpc("ping")).status_code == 200


async def test_redis_outage_fails_closed(tmp_path: Path, keys: Keys) -> None:
    server, clock = fakeredis.FakeServer(), FakeClock()
    env = _instance(tmp_path, keys, server, clock)
    server.connected = False
    resp = await env.rpc("ping")
    assert resp.status_code == 503


# --- phase-2 review P2 (ported PoC test_idem_store_fill) ---------------------------------------

BIG = {"date": "2026-12-24", "party_size": 2, "deposit": 999999}  # over the RAR max_amount
OK = {"date": "2026-12-24", "party_size": 2, "deposit": 1000}


async def test_idem_store_fill_does_not_block_other_users(make_env: Any) -> None:
    """A full global map no longer 503s other users: the heavy user's done entries give way."""
    env = make_env()
    env.store._idem._max = 3
    for i in range(3):
        r = await env.call_tool("reservation.create", BIG, token=env.token(sub="mallory", jti=f"m{i}"))
        assert r.status_code == 403, r.text
    r = await env.call_tool("reservation.create", OK, token=env.token(sub="alice", jti="a1"))
    assert r.status_code == 200, r.text


async def test_idem_quota_per_user_is_429(make_env: Any) -> None:
    env = make_env(lambda c: c.setdefault("idempotency", {}).update(max_keys_per_user=2))
    for i in range(2):
        r = await env.call_tool("reservation.create", BIG, token=env.token(sub="mallory", jti=f"m{i}"))
        assert r.status_code == 403, r.text
    r = await env.call_tool("reservation.create", BIG, token=env.token(sub="mallory", jti="m9"))
    assert r.status_code == 429 and r.json()["error"] == "aci_rate_limited"
    r = await env.call_tool("reservation.create", OK, token=env.token(sub="alice", jti="a1"))
    assert r.status_code == 200, r.text
