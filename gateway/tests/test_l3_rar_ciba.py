"""L3: RAR spending limits, CIBA step-up and denied receipts."""

from __future__ import annotations

import json
from typing import Any

import aci_core
import httpx
import pytest

from aci_gateway.ciba import HttpCibaClient, render_binding_message
from aci_gateway.config import CibaConfig
from aci_gateway.jsonrpc import RpcError
from conftest import DEFAULT_RAR, Env, MakeEnv

ARGS = {"date": "2026-12-24", "party_size": 2, "deposit": 30000}


def grant(**overrides: Any) -> list[dict[str, Any]]:
    return [{**DEFAULT_RAR[0], **overrides}]


async def receipt_of(env: Env, jws: str) -> dict[str, Any]:
    keys = (await env.client.get("/.well-known/aci-receipt-keys.json")).json()
    return json.loads(aci_core.jws_verify(jws, json.dumps(keys), ["EdDSA"])[1])


async def _denied(env: Env, resp: httpx.Response, error: str, reason: str) -> dict[str, Any]:
    assert resp.status_code == 403
    body = resp.json()
    assert body["error"] == error
    receipt = await receipt_of(env, body["receipt"])
    assert receipt["result"] == "denied"
    assert receipt["reason"].startswith(reason)
    assert receipt["billing"]["price_krw"] == 0
    assert env.upstream_requests == []
    assert env.app.state.db.list_usage()[-1].status == "denied"
    return body


@pytest.mark.parametrize("details", [
    None, [], grant(type="other"), grant(merchant="evil.example"),
    grant(max_amount={"currency": "USD", "value": 100000}), grant(actions=["reserve"]),
    grant(valid_until="2000-01-01T00:00:00Z"), grant(valid_until="not-a-date"),
])
async def test_rar_static_denials(env: Env, details: Any) -> None:
    token = env.token(authorization_details=details)
    resp = await env.call_tool("reservation.create", ARGS, token=token)
    await _denied(env, resp, "aci_limit_exceeded", "limit_exceeded")


async def test_rar_over_max_amount_reports_remaining(env: Env) -> None:
    resp = await env.call_tool("reservation.create", {**ARGS, "deposit": 150000})
    body = await _denied(env, resp, "aci_limit_exceeded", "limit_exceeded")
    assert body["remaining"] == {"amount": 100000, "currency": "KRW", "uses": None}


async def test_rar_cumulative_amount_and_uses(env: Env) -> None:
    token = env.token(authorization_details=grant(max_uses=2), jti="tok-cum")
    first = await env.call_tool("reservation.create", {**ARGS, "deposit": 60000}, token=token)
    assert first.status_code == 200
    resp = await env.call_tool("reservation.create", {**ARGS, "deposit": 60000}, token=token)
    assert resp.status_code == 403
    assert resp.json()["remaining"] == {"amount": 40000, "currency": "KRW", "uses": 1}
    ok = await env.call_tool("reservation.create", {**ARGS, "deposit": 40000}, token=token)
    assert ok.status_code == 200
    resp = await env.call_tool("reservation.create", {**ARGS, "deposit": 0}, token=token)
    assert resp.json()["remaining"]["uses"] == 0


async def test_rar_valid_until_future_ok_and_no_jti_ok(env: Env) -> None:
    token = env.token(authorization_details=grant(valid_until="2999-01-01T00:00:00+00:00"))
    assert (await env.call_tool("reservation.create", ARGS, token=token)).status_code == 200
    resp = await env.call_tool("reservation.create", ARGS, token=env.token(jti=None))
    assert resp.status_code == 200  # P5: usage is keyed by the grant, not the token jti


async def test_rar_released_when_upstream_fails(make_env: MakeEnv) -> None:
    calls = {"n": 0}

    def flaky(req: httpx.Request) -> httpx.Response:
        calls["n"] += 1
        if calls["n"] == 1:  # not sent: nothing can have executed -> limit released
            raise httpx.ConnectError("refused", request=req)
        return httpx.Response(201, json={"status": "confirmed"})

    env = make_env(upstream=flaky)
    token = env.token(authorization_details=grant(max_uses=1))
    assert (await env.call_tool("reservation.create", ARGS, token=token)).status_code == 502
    assert (await env.call_tool("reservation.create", ARGS, token=token)).status_code == 200


async def test_rar_invalid_amount(env: Env) -> None:
    resp = await env.call_tool("reservation.create", {**ARGS, "deposit": 12.5})
    assert resp.json()["error"]["code"] == -32602
    resp = await env.call_tool("reservation.create", {**ARGS, "deposit": 30000.0})
    assert resp.status_code == 200


async def test_ciba_approved_receipt_carries_approval(env: Env) -> None:
    resp = await env.call_tool("reservation.create", ARGS)
    assert resp.status_code == 200
    assert env.ciba.requests == [{
        "login_hint": "user-8f2c", "scope": "aci:purchase",
        "binding_message": "예시레스토랑 2026-12-24 2인, 예약금 30,000원 결제",
    }]
    receipt = await receipt_of(env, resp.headers["aci-receipt"])
    assert receipt["approval"] == {"type": "ciba", "ref": "auth-req-1", "status": "approved"}
    assert receipt["result"] == "confirmed"


async def test_ciba_denied_returns_denied_receipt(env: Env) -> None:
    env.ciba.status = "denied"
    resp = await env.call_tool("reservation.create", ARGS, idempotency_key='"deny-1"')
    await _denied(env, resp, "aci_step_up_denied", "step_up_denied")
    receipt = await receipt_of(env, resp.json()["receipt"])
    assert receipt["approval"]["status"] == "denied"
    replay = await env.call_tool("reservation.create", ARGS, idempotency_key='"deny-1"')
    assert replay.status_code == 403
    assert replay.json()["receipt"] == resp.json()["receipt"]
    assert len(env.ciba.requests) == 1


async def test_ciba_timeout_is_retryable(env: Env) -> None:
    env.ciba.status = "timeout"
    resp = await env.call_tool("reservation.create", ARGS, idempotency_key='"slow-1"')
    assert resp.status_code == 401
    assert resp.json()["error"] == "aci_step_up_required"
    assert 'error="insufficient_user_authentication"' in resp.headers["www-authenticate"]
    env.ciba.status = "approved"
    retry = await env.call_tool("reservation.create", ARGS, idempotency_key='"slow-1"')
    assert retry.status_code == 200


async def test_free_scope_without_step_up_skips_ciba(env: Env) -> None:
    resp = await env.call_tool("reservation.cancel", {"reservation_id": "r1"})
    assert resp.status_code == 200
    assert env.ciba.requests == []
    receipt = await receipt_of(env, resp.headers["aci-receipt"])
    assert receipt["approval"] is None


def test_render_binding_message() -> None:
    tmpl = "{service} {date} {deposit:,}원"
    args = {"date": "2026-12-24\n‮evil", "deposit": 30000}
    msg = render_binding_message(tmpl, service="S", tool="t", arguments=args)
    assert msg == "S 2026-12-24 evil 30,000원"  # newline -> space, bidi override dropped
    assert render_binding_message(None, service="S", tool="t.x", arguments={}) == "S: t.x 승인 요청"
    for bad in ({"date": ["x"], "deposit": 1}, {"deposit": 1}, {"date": "d", "deposit": "x"}):
        with pytest.raises(RpcError):
            render_binding_message(tmpl, service="S", tool="t", arguments=bad)


def _ciba_cfg(**kw: Any) -> CibaConfig:
    return CibaConfig(endpoint="https://as/bc", token_endpoint="https://as/token",
                      client_id="gw", poll_interval_s=1, timeout_s=30, **kw)


class _Clock:
    def __init__(self) -> None:
        self.now = 1000.0

    def __call__(self) -> float:
        return self.now

    async def sleep(self, seconds: float) -> None:
        self.now += seconds


def _client(token_replies: list[httpx.Response], bc: httpx.Response | None = None,
            seen: list[httpx.Request] | None = None) -> httpx.AsyncClient:
    replies = iter(token_replies)

    def handler(req: httpx.Request) -> httpx.Response:
        if seen is not None:
            seen.append(req)
        if req.url.path == "/bc":
            return bc or httpx.Response(200, json={"auth_req_id": "ar-1", "interval": 2})
        return next(replies)

    return httpx.AsyncClient(transport=httpx.MockTransport(handler))


def _err(code: str, status: int = 400) -> httpx.Response:
    return httpx.Response(status, json={"error": code})


@pytest.mark.parametrize(("replies", "status"), [
    ([_err("authorization_pending"), _err("slow_down"), httpx.Response(200, json={})], "approved"),
    ([_err("access_denied")], "denied"),
    ([_err("expired_token")], "timeout"),
    ([_err("authorization_pending")] * 100, "timeout"),
])
async def test_http_ciba_client_poll(replies: list[httpx.Response], status: str) -> None:
    clock = _Clock()
    seen: list[httpx.Request] = []
    client = HttpCibaClient(_ciba_cfg(), _client(replies, seen=seen), clock=clock,
                            sleep=clock.sleep)
    outcome = await client.request_approval(login_hint="u", binding_message="m", scope="s")
    assert outcome.status == status
    assert outcome.ref == "ar-1"
    form = dict(httpx.QueryParams(seen[0].content.decode()))
    assert form == {"scope": "openid s", "login_hint": "u", "binding_message": "m",
                    "requested_expiry": "30", "client_id": "gw"}


async def test_http_ciba_client_errors(monkeypatch: pytest.MonkeyPatch) -> None:
    from aci_gateway import errors

    clock = _Clock()
    denied = HttpCibaClient(_ciba_cfg(), _client([], bc=_err("access_denied")), clock=clock)
    assert (await denied.request_approval(login_hint="u", binding_message="m", scope="s")).status \
        == "denied"
    for bc, replies in ((_err("invalid_request"), []), (None, [_err("server_error", 500)])):
        client = HttpCibaClient(_ciba_cfg(), _client(replies, bc=bc), clock=clock,
                                sleep=clock.sleep)
        with pytest.raises(errors.AciError):
            await client.request_approval(login_hint="u", binding_message="m", scope="s")

    def boom(_req: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("down")

    down = HttpCibaClient(_ciba_cfg(), httpx.AsyncClient(transport=httpx.MockTransport(boom)),
                          clock=clock)
    with pytest.raises(errors.AciError):
        await down.request_approval(login_hint="u", binding_message="m", scope="s")

    cfg = _ciba_cfg(client_auth="client_secret_basic", client_secret_env="TEST_CIBA_SECRET")
    seen: list[httpx.Request] = []
    basic = HttpCibaClient(cfg, _client([httpx.Response(200, json={})], seen=seen), clock=clock,
                           sleep=clock.sleep)
    with pytest.raises(errors.AciError):  # secret env var unset
        await basic.request_approval(login_hint="u", binding_message="m", scope="s")
    monkeypatch.setenv("TEST_CIBA_SECRET", "s3cret")
    await basic.request_approval(login_hint="u", binding_message="m", scope="s")
    assert seen[0].headers["authorization"].startswith("Basic ")
    assert "client_id" not in seen[0].content.decode()
