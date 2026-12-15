"""L3: DPoP sender-constrained tokens and Idempotency-Key replay/conflict handling."""

from __future__ import annotations

import json
import uuid
from typing import Any

import agentgw_core
import httpx
import pytest

from agentgw.idempotency import fingerprint, parse_idempotency_key, store_key
from conftest import RESOURCE, Env, MakeEnv

ARGS = {"date": "2026-12-24", "party_size": 2, "deposit": 30000}
DPOP_KEY = agentgw_core.generate_ed25519_jwk()
JKT = agentgw_core.jwk_thumbprint(agentgw_core.public_jwk(DPOP_KEY))


def proof(env: Env, token: str, *, htu: str = RESOURCE, method: str = "POST") -> str:
    return agentgw_core.sign_dpop_proof(DPOP_KEY, method, htu, int(env.clock.now),
                                    uuid.uuid4().hex, token)


def bound_token(env: Env) -> str:
    return env.token(cnf={"jkt": JKT})


def _www(resp: httpx.Response) -> str:
    return resp.headers.get("www-authenticate", "")


async def test_dpop_bound_token_with_valid_proof(env: Env) -> None:
    token = bound_token(env)
    resp = await env.call_tool("reservation.create", ARGS,
                               extra={"authorization": f"DPoP {token}", "dpop": proof(env, token)})
    assert resp.status_code == 200
    assert "aci-receipt" in resp.headers


@pytest.mark.parametrize("case", ["bearer", "no_proof", "two_proofs", "wrong_htu", "wrong_method",
                                  "other_token"])
async def test_dpop_rejections(env: Env, case: str) -> None:
    token = bound_token(env)
    headers: dict[str, str] = {"authorization": f"DPoP {token}", "dpop": proof(env, token)}
    if case == "bearer":  # cnf-bound token presented as Bearer
        headers = {"authorization": f"Bearer {token}"}
    elif case == "no_proof":
        del headers["dpop"]
    elif case == "two_proofs":
        headers["dpop"] = f"{headers['dpop']}, {headers['dpop']}"
    elif case == "wrong_htu":
        headers["dpop"] = proof(env, token, htu="https://evil.example/mcp")
    elif case == "wrong_method":
        headers["dpop"] = proof(env, token, method="GET")
    else:
        headers["dpop"] = proof(env, env.token(cnf={"jkt": JKT}, jti="tok-2"))
    resp = await env.rpc("ping", extra=headers)
    assert resp.status_code == 401
    assert resp.json()["error"] == "aci_token_invalid"
    assert _www(resp) == 'DPoP error="invalid_dpop_proof", algs="EdDSA ES256"'


async def test_dpop_proof_replay_rejected(env: Env) -> None:
    token = bound_token(env)
    headers = {"authorization": f"DPoP {token}", "dpop": proof(env, token)}
    assert (await env.rpc("ping", extra=headers)).status_code == 200
    replay = await env.rpc("ping", extra=headers)
    assert replay.status_code == 401
    assert "already used" in replay.json()["message"]


async def test_require_dpop_for_mutating_tools(make_env: MakeEnv) -> None:
    env = make_env(lambda c: c["authorization"].update(require_dpop=True))
    assert (await env.call_tool("reservation.search", {"date": "d"})).status_code == 200
    resp = await env.call_tool("reservation.create", ARGS)
    assert resp.status_code == 401
    assert _www(resp).startswith('DPoP error="invalid_dpop_proof"')
    assert env.upstream_requests[-1].url.path == "/reservations/availability"


@pytest.mark.parametrize("key", [None, "plain", '""', '"' + "x" * 256 + '"', '"a\\"b"'])
async def test_idempotency_key_required_and_validated(env: Env, key: str | None) -> None:
    resp = await env.call_tool("reservation.create", ARGS, idempotency_key=key)
    assert resp.status_code == 400
    assert resp.json()["error"] == "aci_idempotency_error"
    assert env.upstream_requests == []


async def test_idempotent_replay_returns_same_receipt(env: Env) -> None:
    first = await env.call_tool("reservation.create", ARGS, idempotency_key='"order-1"')
    second = await env.call_tool("reservation.create", ARGS, idempotency_key='"order-1"',
                                 msg_id=99)
    assert second.status_code == 200
    assert second.headers["idempotent-replayed"] == "true"
    assert second.headers["aci-receipt"] == first.headers["aci-receipt"]
    assert second.json()["id"] == 99
    assert second.json()["result"] == first.json()["result"]
    assert len(env.upstream_requests) == 1
    assert len(env.app.state.db.list_receipts()) == 1
    receipt = json.loads(agentgw_core.jws_verify(
        first.headers["aci-receipt"], json.dumps(await _receipt_keys(env)), ["EdDSA"])[1])
    assert receipt["idempotency_key"] == "order-1"


async def _receipt_keys(env: Env) -> dict[str, Any]:
    return (await env.client.get("/.well-known/aci-receipt-keys.json")).json()


async def test_idempotency_conflict(env: Env) -> None:
    await env.call_tool("reservation.create", ARGS, idempotency_key='"order-2"')
    resp = await env.call_tool("reservation.create", {**ARGS, "deposit": 1},
                               idempotency_key='"order-2"')
    assert resp.status_code == 422
    assert resp.json()["error"] == "aci_idempotency_error"


async def test_idempotency_in_flight(env: Env) -> None:
    key = store_key("https://agent.example", "user-8f2c", "order-3")
    await env.store.idem_begin(key, fingerprint("reservation.create", ARGS), 60)
    resp = await env.call_tool("reservation.create", ARGS, idempotency_key='"order-3"')
    assert resp.status_code == 409


async def test_idempotency_scoped_per_user(env: Env) -> None:
    await env.call_tool("reservation.create", ARGS, idempotency_key='"shared"')
    other = await env.call_tool("reservation.create", ARGS, idempotency_key='"shared"',
                                token=env.token(sub="user-other", jti="tok-o"))
    assert other.status_code == 200
    assert "idempotent-replayed" not in other.headers
    assert len(env.upstream_requests) == 2


async def test_upstream_failure_releases_key(make_env: MakeEnv) -> None:
    calls = {"n": 0}

    def flaky(req: httpx.Request) -> httpx.Response:
        calls["n"] += 1
        if calls["n"] == 1:  # P1: connection refused = not sent -> the key is released
            raise httpx.ConnectError("refused", request=req)
        return httpx.Response(201, json={"status": "confirmed"})

    env = make_env(upstream=flaky)
    first = await env.call_tool("reservation.create", ARGS, idempotency_key='"retry-1"')
    assert first.status_code == 502
    second = await env.call_tool("reservation.create", ARGS, idempotency_key='"retry-1"')
    assert second.status_code == 200 and "aci-receipt" in second.headers
    assert "idempotent-replayed" not in second.headers


def test_parse_idempotency_key() -> None:
    assert parse_idempotency_key(' "abc-123" ') == "abc-123"
