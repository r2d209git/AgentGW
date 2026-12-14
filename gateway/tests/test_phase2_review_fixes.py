"""Phase-2 security re-review (docs/reviews/gateway-security-review-phase2.md): the secreview PoCs
from test_p2.py, ported to assert the FIXED behaviour, plus a regression test per gateway fix."""

from __future__ import annotations

import asyncio
import json
from datetime import UTC, datetime
from typing import Any

import httpx
import pytest
from pydantic import ValidationError

from aci_gateway import errors
from aci_gateway.ciba import ApprovalOutcome, HttpCibaClient
from aci_gateway.config import CibaConfig
from aci_gateway.schemas import close_input_schema
from aci_gateway.state import StateStoreError
from conftest import DEFAULT_RAR, Env, MakeEnv, default_upstream

ARGS = {"date": "2026-12-24", "party_size": 2, "deposit": 60000}
SMALL = {"date": "2026-12-24", "party_size": 2, "deposit": 1000}


def grant(**overrides: Any) -> list[dict[str, Any]]:
    return [{**DEFAULT_RAR[0], **overrides}]


# --- P1: ambiguous upstream failures keep the limit and replay "outcome unknown" ---

async def test_p1_timeout_after_commit_never_executes_twice(make_env: MakeEnv) -> None:
    committed: list[int] = []
    seen_keys: list[str | None] = []

    def up(req: httpx.Request) -> httpx.Response:
        if req.url.path == "/reservations":
            committed.append(json.loads(req.content)["deposit"])
            seen_keys.append(req.headers.get("idempotency-key"))
            if len(committed) == 1:
                raise httpx.ReadTimeout("response lost", request=req)  # upstream DID commit
            return httpx.Response(201, json={"id": "r-2", "status": "confirmed"})
        return default_upstream(req)

    env = make_env(upstream=up)
    r1 = await env.call_tool("reservation.create", ARGS, idempotency_key='"k1"')
    r2 = await env.call_tool("reservation.create", ARGS, idempotency_key='"k1"')
    assert r1.status_code == 504 and r1.json()["error"] == "aci_upstream_outcome_unknown"
    assert r2.status_code == 504 and r2.headers["idempotent-replayed"] == "true"
    assert committed == [60000]  # the retry did not re-execute
    # the consumed limit was kept: another 60000 would exceed max_amount 100000
    r3 = await env.call_tool("reservation.create", ARGS, idempotency_key='"k2"')
    assert r3.status_code == 403 and r3.json()["error"] == "aci_limit_exceeded"
    assert committed == [60000]
    key = seen_keys[0]
    assert key is not None and len(key) == 66 and key.startswith('"') and key.endswith('"')
    statuses = [u.status for u in env.app.state.db.list_usage()]
    assert "upstream_unknown" in statuses


@pytest.mark.parametrize("reply", [
    httpx.Response(500, text="boom"),
    httpx.Response(201, content=b"x" * (4 * 1024 * 1024 + 1)),
])
async def test_p1_5xx_and_oversized_are_unknown(make_env: MakeEnv, reply: httpx.Response) -> None:
    env = make_env(upstream=lambda _r: reply)
    resp = await env.call_tool("reservation.create", SMALL, idempotency_key='"u1"')
    assert resp.status_code == 502 and resp.json()["error"] == "aci_upstream_outcome_unknown"
    again = await env.call_tool("reservation.create", SMALL, idempotency_key='"u1"')
    assert again.headers.get("idempotent-replayed") == "true"
    assert len(env.upstream_requests) == 1


async def test_p1_connect_error_releases_and_allows_retry(make_env: MakeEnv) -> None:
    calls = {"n": 0}

    def up(req: httpx.Request) -> httpx.Response:
        calls["n"] += 1
        if calls["n"] == 1:
            raise httpx.ConnectError("refused", request=req)
        return default_upstream(req)

    env = make_env(upstream=up)
    token = env.token(authorization_details=grant(max_uses=1))
    first = await env.call_tool("reservation.create", SMALL, token=token, idempotency_key='"c1"')
    assert first.status_code == 502 and first.json()["error"] == "aci_upstream_error"
    second = await env.call_tool("reservation.create", SMALL, token=token, idempotency_key='"c1"')
    assert second.status_code == 200 and "aci-receipt" in second.headers


async def test_p1_definite_tool_error_releases_limit(env: Env) -> None:
    token = env.token(authorization_details=grant(max_uses=1))
    bad = await env.call_tool("reservation.create", {**SMALL, "party_size": 9}, token=token)
    assert bad.json()["result"]["isError"] is True  # billable 422: nothing was bought
    ok = await env.call_tool("reservation.create", SMALL, token=token)
    assert ok.status_code == 200


# --- P2: per-user idempotency quota, short TTL for denials ---

async def test_p2_idem_quota_is_per_user(make_env: MakeEnv) -> None:
    def o(raw: dict[str, Any]) -> None:
        raw["idempotency"] = {"max_keys_per_user": 3}

    env = make_env(o)
    big = {**ARGS, "deposit": 999999}
    for i in range(3):
        r = await env.call_tool("reservation.create", big,
                                token=env.token(sub="mallory", jti=f"m{i}"))
        assert r.status_code == 403, r.text
    r = await env.call_tool("reservation.create", big, token=env.token(sub="mallory", jti="m3"))
    assert r.status_code == 429 and r.json()["error"] == "aci_rate_limited"
    alice = await env.call_tool("reservation.create", SMALL, token=env.token(sub="alice"))
    assert alice.status_code == 200
    env.clock.now += 601  # denied responses only live idempotency.denied_ttl_s
    r = await env.call_tool("reservation.create", big, token=env.token(sub="mallory", jti="m4"))
    assert r.status_code == 403


# --- P3: L3 controls cannot be skipped by configuration ---

def _nonmutating_purchase(raw: dict[str, Any]) -> None:
    tool = dict(raw["tools"]["reservation.create"])
    tool["mutating"] = False
    raw["tools"]["reservation.quickpay"] = tool


def _amount_without_mutating(raw: dict[str, Any]) -> None:
    raw["tools"]["reservation.search"]["amount"] = {"value": "/party_size"}


def _stepup_method(raw: dict[str, Any]) -> None:
    raw["upstream"] = {"type": "mcp", "url": "http://upstream.test/mcp"}
    raw["methods"] = {"x/charge": "aci:purchase"}


@pytest.mark.parametrize("override", [_nonmutating_purchase, _amount_without_mutating,
                                      _stepup_method])
def test_p3_config_rejects_l3_bypass(make_env: MakeEnv, override: Any) -> None:
    with pytest.raises(ValidationError, match="mutating: true|step-up scope"):
        make_env(override)


# --- P4: nested objects are closed; top-level must be an object ---

async def test_p4_nested_objects_closed(make_env: MakeEnv) -> None:
    def o(raw: dict[str, Any]) -> None:
        props = raw["tools"]["reservation.search"]["input_schema"]["properties"]
        props["filter"] = {"type": "object", "properties": {"area": {"type": "string"}}}
        props["tags"] = {"type": "array", "items": {"properties": {"k": {"type": "string"}}}}
        props["open"] = {"type": "object", "additionalProperties": True}

    env = make_env(o)
    for args in ({"filter": {"user_id": "victim", "admin": True}},
                 {"tags": [{"k": "a", "admin": True}]}):
        resp = await env.call_tool("reservation.search", {"date": "d", **args})
        assert resp.json()["error"]["code"] == -32602
    assert env.upstream_requests == []
    ok = await env.call_tool("reservation.search", {"date": "d", "filter": {"area": "x"},
                                                    "open": {"anything": 1}})
    assert "result" in ok.json()


@pytest.mark.parametrize("schema", [{"properties": {"a": {"type": "string"}}},
                                    {"type": "array"}])
def test_p4_top_level_must_be_object(make_env: MakeEnv, schema: dict[str, Any]) -> None:
    def o(raw: dict[str, Any]) -> None:
        raw["tools"]["reservation.search"]["input_schema"] = schema

    with pytest.raises(ValidationError, match="top-level"):
        make_env(o)


def test_p4_combinators_closed() -> None:
    closed = close_input_schema({
        "type": "object", "$defs": {"d": {"type": "object"}},
        "properties": {"x": {"anyOf": [{"type": "object"}, {"type": "string"}]},
                       "y": {"not": {"required": ["z"]}},
                       "t": {"prefixItems": [{"type": "object"}]}},
        "if": {"properties": {"a": {"const": 1}}}, "then": {"type": "object"},
    })
    assert closed["additionalProperties"] is False
    assert closed["$defs"]["d"]["additionalProperties"] is False
    assert closed["properties"]["x"]["anyOf"][0]["additionalProperties"] is False
    assert "additionalProperties" not in closed["properties"]["x"]["anyOf"][1]
    assert closed["properties"]["y"]["not"]["additionalProperties"] is False
    assert closed["properties"]["t"]["prefixItems"][0]["additionalProperties"] is False
    assert closed["if"]["additionalProperties"] is False
    assert closed["then"]["additionalProperties"] is False


# --- P5: RAR usage survives token refresh ---

async def test_p5_refresh_does_not_reset_usage(env: Env) -> None:
    details = grant(max_uses=1)
    first = await env.call_tool("reservation.create", SMALL,
                                token=env.token(jti="t1", authorization_details=details))
    assert first.status_code == 200
    refreshed = await env.call_tool("reservation.create", SMALL,
                                    token=env.token(jti="t2", authorization_details=details))
    assert refreshed.status_code == 403 and refreshed.json()["error"] == "aci_limit_exceeded"


async def test_p5_grant_id_claim_keys_usage(env: Env) -> None:
    details = grant(max_uses=1)
    a = env.token(jti="t1", grant_id="g-1", authorization_details=details)
    b = env.token(jti="t2", grant_id="g-1", authorization_details=details, client_id="other")
    c = env.token(jti="t3", grant_id="g-2", authorization_details=details)
    assert (await env.call_tool("reservation.create", SMALL, token=a)).status_code == 200
    assert (await env.call_tool("reservation.create", SMALL, token=b)).status_code == 403
    assert (await env.call_tool("reservation.create", SMALL, token=c)).status_code == 200


async def test_p5_usage_ttl_follows_valid_until_or_config(env: Env) -> None:
    until = env.clock.now + 7 * 24 * 3600
    iso = datetime.fromtimestamp(until, UTC).isoformat()
    assert (await env.call_tool("reservation.create", SMALL, token=env.token(
        authorization_details=grant(valid_until=iso)))).status_code == 200
    assert (await env.call_tool("reservation.create", SMALL, token=env.token(
        authorization_details=grant(max_uses=7)))).status_code == 200
    expiries = sorted(e.expires_at - env.clock.now for k, e in env.store._limits._data.items()
                      if k.startswith("aci:rar:"))
    assert expiries[0] == pytest.approx(7 * 24 * 3600 + 60, abs=2)
    assert expiries[1] == pytest.approx(30 * 24 * 3600 + 60, abs=2)


# --- P7: integers beyond 2^53-1 are rejected (no JCS folding / fingerprint collision) ---

async def test_p7_bigint_rejected(make_env: MakeEnv) -> None:
    def o(raw: dict[str, Any]) -> None:
        raw["tools"]["reservation.cancel"]["input_schema"]["properties"]["reservation_id"] = {
            "type": "integer"}

    env = make_env(o)
    r1 = await env.call_tool("reservation.cancel", {"reservation_id": 9007199254740993},
                             idempotency_key='"same"')
    assert r1.status_code == 400 and r1.json()["error"] == "aci_bad_request"
    ok = await env.call_tool("reservation.cancel", {"reservation_id": 9007199254740991},
                             idempotency_key='"same"')
    assert ok.status_code == 200
    assert len(env.upstream_requests) == 1


# --- P8: idem_complete failure still returns the result; in-flight keys expire quickly ---

async def test_p8_complete_failure_returns_result(env: Env, monkeypatch: pytest.MonkeyPatch,
                                                  caplog: pytest.LogCaptureFixture) -> None:
    begun: list[int] = []
    original_begin = env.store.idem_begin

    async def spy_begin(key: str, fp: str, ttl_s: int, **kw: Any) -> Any:
        begun.append(ttl_s)
        return await original_begin(key, fp, ttl_s, **kw)

    async def boom(*_a: Any, **_k: Any) -> None:
        raise StateStoreError("redis down")

    monkeypatch.setattr(env.store, "idem_begin", spy_begin)
    monkeypatch.setattr(env.store, "idem_complete", boom)
    r1 = await env.call_tool("reservation.create", SMALL, idempotency_key='"k9"')
    assert r1.status_code == 200 and "aci-receipt" in r1.headers
    assert "ALARM idem_complete_failed" in caplog.text
    assert begun == [5 + 120 + 60]  # upstream.timeout_s + ciba.timeout_s + slack
    r2 = await env.call_tool("reservation.create", SMALL, idempotency_key='"k9"')
    assert r2.status_code == 409  # still in flight, but only for the short in-flight TTL


# --- P9: CIBA anti-fatigue ---

async def test_p9_cooldown_after_three_denials(env: Env) -> None:
    env.ciba.status = "denied"
    for _ in range(3):
        resp = await env.call_tool("reservation.create", SMALL)
        assert resp.status_code == 403 and "receipt" in resp.json()
    cooled = await env.call_tool("reservation.create", SMALL)
    assert cooled.status_code == 403 and cooled.json()["error"] == "aci_step_up_denied"
    assert "receipt" not in cooled.json()
    assert len(env.ciba.requests) == 3  # the AS was not contacted during the cooldown
    env.clock.now += 601
    env.ciba.status = "approved"
    assert (await env.call_tool("reservation.create", SMALL)).status_code == 200
    assert len(env.ciba.requests) == 4


async def test_p9_approval_resets_denial_streak(env: Env) -> None:
    token = env.token(authorization_details=grant(max_uses=100))
    for status in ("denied", "denied", "approved", "denied", "denied"):
        env.ciba.status = status
        await env.call_tool("reservation.create", SMALL, token=token)
    env.clock.now += 60
    env.ciba.status = "approved"
    assert (await env.call_tool("reservation.create", SMALL, token=token)).status_code == 200


async def test_p9_per_minute_limit(env: Env) -> None:
    token = env.token(authorization_details=grant(max_uses=100))
    for _ in range(5):
        assert (await env.call_tool("reservation.create", SMALL, token=token)).status_code == 200
    limited = await env.call_tool("reservation.create", SMALL, token=token)
    assert limited.status_code == 429 and "retry-after" in limited.headers
    assert len(env.ciba.requests) == 5


async def test_p9_one_pending_request_per_user(env: Env, monkeypatch: pytest.MonkeyPatch) -> None:
    release = asyncio.Event()
    started = asyncio.Event()

    async def slow(**_kw: Any) -> ApprovalOutcome:
        started.set()
        await release.wait()
        return ApprovalOutcome("approved", "ref")

    monkeypatch.setattr(env.ciba, "request_approval", slow)
    first = asyncio.create_task(env.call_tool("reservation.create", SMALL))
    await started.wait()
    second = await env.call_tool("reservation.create", SMALL)
    assert second.status_code == 429 and second.json()["error"] == "aci_rate_limited"
    release.set()
    assert (await first).status_code == 200
    assert (await env.call_tool("reservation.create", SMALL)).status_code == 200


# --- P10: CIBA failures expose a fixed message only ---

def _ciba_client(handler: Any) -> HttpCibaClient:
    cfg = CibaConfig(endpoint="https://as.test/bc", token_endpoint="https://as.test/token",
                     client_id="gw", poll_interval_s=1, timeout_s=5)

    async def no_sleep(_s: float) -> None:
        return None

    return HttpCibaClient(cfg, httpx.AsyncClient(transport=httpx.MockTransport(handler)),
                          clock=lambda: 0.0, sleep=no_sleep)


def _refuse(req: httpx.Request) -> httpx.Response:
    raise httpx.ConnectError("secret-host 10.0.0.7 refused", request=req)


def _bc_rejected(_req: httpx.Request) -> httpx.Response:
    return httpx.Response(400, json={"error": "internal_secret_error"})


def _token_error(req: httpx.Request) -> httpx.Response:
    if req.url.path == "/bc":
        return httpx.Response(200, json={"auth_req_id": "a"})
    return httpx.Response(500, json={"error": "internal_secret_error"})


@pytest.mark.parametrize("handler", [_refuse, _bc_rejected, _token_error])
async def test_p10_ciba_errors_are_generic(handler: Any, caplog: pytest.LogCaptureFixture) -> None:
    with pytest.raises(errors.AciError) as info:
        await _ciba_client(handler).request_approval(login_hint="u", binding_message="m",
                                                     scope="s")
    assert info.value.message == "step_up_unavailable"
    assert b"secret" not in info.value.to_response().body
    assert "secret" in caplog.text  # details stay in the log


async def test_p10_gateway_response_is_generic(env: Env, monkeypatch: pytest.MonkeyPatch) -> None:
    async def down(**_kw: Any) -> ApprovalOutcome:
        raise errors.step_up_unavailable()

    monkeypatch.setattr(env.ciba, "request_approval", down)
    resp = await env.call_tool("reservation.create", SMALL)
    assert resp.status_code == 502 and resp.json()["message"] == "step_up_unavailable"
