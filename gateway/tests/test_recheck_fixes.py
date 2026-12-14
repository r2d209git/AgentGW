"""Phase-2 recheck (docs/reviews/gateway-security-review-phase2.md "수정 확인 (재검토)"): the
secreview PoCs from test_recheck.py ported to assert the FIXED behaviour (gateway items N1, N2, N6
and the CIBA slow_down / allOf notes)."""

from __future__ import annotations

import asyncio
import json
import socket
import sqlite3
from typing import Any

import httpx
import pytest
from jsonschema import Draft202012Validator

from aci_gateway import errors
from aci_gateway.ciba import MAX_POLL_INTERVAL_S, HttpCibaClient
from aci_gateway.config import CibaConfig
from aci_gateway.schemas import close_input_schema
from aci_gateway.upstream.http import bounded_request, request_timeout
from conftest import DEFAULT_RAR, Env, MakeEnv, default_upstream

ARGS = {"date": "2026-12-24", "party_size": 2, "deposit": 1000}


def one_use() -> list[dict[str, Any]]:
    return [{**DEFAULT_RAR[0], "max_uses": 1}]


def posts(env: Env) -> int:
    return len([q for q in env.upstream_requests if q.method == "POST"])


# --- N1: nothing after the upstream call started may release the key ---

async def test_n1_deep_json_is_unknown_and_never_reexecutes(make_env: MakeEnv) -> None:
    committed: list[int] = []

    def up(req: httpx.Request) -> httpx.Response:
        if req.url.path == "/reservations":
            committed.append(json.loads(req.content)["deposit"])
            if len(committed) == 1:
                return httpx.Response(201, content=b"[" * 100_000 + b"]" * 100_000,
                                      headers={"content-type": "application/json"})
            return httpx.Response(201, json={"id": "r-2", "status": "confirmed"})
        return default_upstream(req)

    env = make_env(upstream=up)
    r1 = await env.call_tool("reservation.create", ARGS, idempotency_key='"k1"')
    r2 = await env.call_tool("reservation.create", ARGS, idempotency_key='"k1"')
    assert r1.status_code == 502 and r1.json()["error"] == "aci_upstream_outcome_unknown"
    assert r2.status_code == 502 and r2.headers["idempotent-replayed"] == "true"
    assert committed == [1000]


async def test_n1_metering_failure_still_returns_result(
    env: Env, caplog: pytest.LogCaptureFixture
) -> None:
    db = env.app.state.db
    original = db.insert_usage
    state = {"fail": True}

    async def flaky(rec: Any) -> None:
        if state["fail"]:
            raise sqlite3.OperationalError("database or disk is full")
        await original(rec)

    db.insert_usage = flaky
    r1 = await env.call_tool("reservation.create", ARGS, idempotency_key='"m1"')
    state["fail"] = False
    r2 = await env.call_tool("reservation.create", ARGS, idempotency_key='"m1"')
    assert r1.status_code == 200 and "aci-receipt" in r1.headers
    assert r2.headers["idempotent-replayed"] == "true"
    assert r2.headers["aci-receipt"] == r1.headers["aci-receipt"]
    assert posts(env) == 1
    assert "ALARM metering_failed" in caplog.text


async def test_n1_receipt_and_metering_failure_together(
    env: Env, monkeypatch: pytest.MonkeyPatch
) -> None:
    async def broken(*_a: Any, **_k: Any) -> Any:
        raise sqlite3.OperationalError("disk I/O error")

    monkeypatch.setattr(env.app.state.db, "insert_usage", broken)
    monkeypatch.setattr(env.app.state.db, "append_receipt", broken)
    r1 = await env.call_tool("reservation.create", ARGS, idempotency_key='"rf"')
    assert r1.status_code == 200 and r1.headers["aci-receipt-status"] == "failed"
    r2 = await env.call_tool("reservation.create", ARGS, idempotency_key='"rf"')
    assert r2.headers["idempotent-replayed"] == "true"
    assert posts(env) == 1


async def test_n1_unexpected_exception_after_send_is_unknown(make_env: MakeEnv) -> None:
    def up(req: httpx.Request) -> httpx.Response:
        if req.url.path == "/reservations":
            raise KeyError("transport bug")  # not an httpx error
        return default_upstream(req)

    env = make_env(upstream=up)
    token = env.token(authorization_details=one_use())
    r1 = await env.call_tool("reservation.create", ARGS, token=token, idempotency_key='"x1"')
    assert r1.status_code == 502 and r1.json()["error"] == "aci_upstream_outcome_unknown"
    again = await env.call_tool("reservation.create", ARGS, token=token, idempotency_key='"x1"')
    assert again.headers["idempotent-replayed"] == "true"
    other = await env.call_tool("reservation.create", ARGS, token=token, idempotency_key='"x2"')
    assert other.status_code == 403  # the single use stays consumed
    assert posts(env) == 1
    assert env.app.state.db.list_usage()[0].status == "upstream_unknown"


# --- N2: connect / pool timeouts are "not sent" ---

def test_n2_connect_and_pool_timeouts_shorter_than_deadline() -> None:
    assert request_timeout(30).connect == 5 and request_timeout(30).pool == 5
    assert request_timeout(0.5).connect == 0.25 and request_timeout(0.5).read == 0.5


async def test_n2_pool_wait_is_not_sent() -> None:
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(16)
    srv.setblocking(False)
    port = srv.getsockname()[1]
    held: list[socket.socket] = []

    async def acceptor() -> None:
        loop = asyncio.get_running_loop()
        while True:
            conn, _ = await loop.sock_accept(srv)
            held.append(conn)  # never answer

    task = asyncio.create_task(acceptor())
    client = httpx.AsyncClient(limits=httpx.Limits(max_connections=1))
    url = f"http://127.0.0.1:{port}/x"
    try:
        first = asyncio.create_task(bounded_request(client, "POST", url, max_bytes=1000,
                                                    deadline_s=1.0, content=b"{}"))
        await asyncio.sleep(0.1)
        with pytest.raises(errors.AciError) as info:  # waits for the pool: nothing was sent
            await bounded_request(client, "POST", url, max_bytes=1000, deadline_s=0.5,
                                  content=b"{}")
        assert not isinstance(info.value, errors.UpstreamOutcomeUnknown)
        assert "PoolTimeout" in info.value.message
        with pytest.raises(errors.UpstreamOutcomeUnknown):  # this one was sent
            await first
    finally:
        task.cancel()
        for conn in held:
            conn.close()
        srv.close()
        await client.aclose()


class _SlowConnect(httpx.AsyncBaseTransport):
    """Like httpcore on a black-holed SYN: ConnectTimeout after the connect timeout."""

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        await asyncio.sleep(request.extensions["timeout"]["connect"])
        raise httpx.ConnectTimeout("connect timed out", request=request)


async def test_n2_connect_timeout_is_not_sent() -> None:
    client = httpx.AsyncClient(transport=_SlowConnect())
    with pytest.raises(errors.AciError) as info:
        await bounded_request(client, "POST", "http://10.255.255.1/x", max_bytes=10,
                              deadline_s=0.3, content=b"{}")
    assert not isinstance(info.value, errors.UpstreamOutcomeUnknown)
    assert "ConnectTimeout" in info.value.message


# --- N6: malformed MCP replies are unknown; only a JSON-RPC error releases the limit ---

def _mcp(raw: dict[str, Any]) -> None:
    raw["upstream"] = {"type": "mcp", "url": "http://mcp.test/mcp", "timeout_s": 5}


def _mcp_upstream(reply: Any) -> Any:
    def handler(req: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json=reply(json.loads(req.content)["id"]))
    return handler


@pytest.mark.parametrize("reply", [
    lambda _id: {},
    lambda i: {"jsonrpc": "2.0", "id": i, "result": "x"},
    lambda i: {"jsonrpc": "2.0", "id": f"other-{i}", "result": {"content": []}},
    lambda i: {"jsonrpc": "2.0", "id": i, "result": {"content": []},
               "error": {"code": -1, "message": "m"}},
])
async def test_n6_malformed_mcp_reply_is_unknown(make_env: MakeEnv, reply: Any) -> None:
    env = make_env(_mcp, upstream=_mcp_upstream(reply))
    token = env.token(authorization_details=one_use())
    r1 = await env.call_tool("reservation.create", ARGS, token=token)
    assert r1.status_code == 502 and r1.json()["error"] == "aci_upstream_outcome_unknown"
    r2 = await env.call_tool("reservation.create", ARGS, token=token)
    assert r2.status_code == 403 and r2.json()["error"] == "aci_limit_exceeded"


async def test_n6_jsonrpc_error_releases_limit(make_env: MakeEnv) -> None:
    calls = {"n": 0}

    def reply(i: Any) -> dict[str, Any]:
        calls["n"] += 1
        if calls["n"] == 1:
            return {"jsonrpc": "2.0", "id": i, "error": {"code": -32000, "message": "sold out"}}
        return {"jsonrpc": "2.0", "id": i, "result": {"content": [], "structuredContent": {}}}

    env = make_env(_mcp, upstream=_mcp_upstream(reply))
    token = env.token(authorization_details=one_use())
    r1 = await env.call_tool("reservation.create", ARGS, token=token)
    assert r1.json()["error"]["code"] == -32000
    r2 = await env.call_tool("reservation.create", ARGS, token=token)
    assert r2.status_code == 200 and "aci-receipt" in r2.headers


# --- Notes: CIBA slow_down is capped and sleeps never overrun the deadline ---

async def test_ciba_slow_down_capped_and_clipped() -> None:
    now = {"t": 0.0}
    sleeps: list[float] = []

    async def sleep(s: float) -> None:
        sleeps.append(s)
        now["t"] += s

    def handler(req: httpx.Request) -> httpx.Response:
        if req.url.path == "/bc":
            return httpx.Response(200, json={"auth_req_id": "a", "interval": 5})
        return httpx.Response(400, json={"error": "slow_down"})

    cfg = CibaConfig(endpoint="https://as.test/bc", token_endpoint="https://as.test/token",
                     client_id="gw", timeout_s=120)
    client = HttpCibaClient(cfg, httpx.AsyncClient(transport=httpx.MockTransport(handler)),
                            clock=lambda: now["t"], sleep=sleep)
    outcome = await client.request_approval(login_hint="u", binding_message="m", scope="s")
    assert outcome.status == "timeout"
    assert max(sleeps) <= MAX_POLL_INTERVAL_S
    assert sum(sleeps) == pytest.approx(120)  # the last sleep is clipped to the deadline


# --- Notes: allOf compositions work with unevaluatedProperties (README tip) ---

def test_allof_with_unevaluated_properties() -> None:
    schema = close_input_schema({
        "type": "object", "unevaluatedProperties": False,
        "allOf": [
            {"properties": {"a": {"type": "integer"}, "n": {"type": "object"}}},
            {"properties": {"b": {"type": "integer"}}},
        ],
    })
    assert "additionalProperties" not in schema["allOf"][0]  # branch roots stay open
    assert schema["allOf"][0]["properties"]["n"]["additionalProperties"] is False
    validator = Draft202012Validator(schema)
    assert validator.is_valid({"a": 1, "b": 2})
    assert not validator.is_valid({"a": 1, "c": 3})
    assert not validator.is_valid({"a": 1, "n": {"x": 1}})
    plain = close_input_schema({"type": "object", "allOf": [
        {"properties": {"a": {}}}, {"properties": {"b": {}}}]})
    assert not Draft202012Validator(plain).is_valid({"a": 1, "b": 2})  # fail-closed default


# --- Residual: client disconnect (cancellation) after the upstream call started ---

def _blocking_upstream(committed: list[int], gate: asyncio.Event, sent: asyncio.Event) -> Any:
    async def up(req: httpx.Request) -> httpx.Response:
        if req.url.path == "/reservations":
            committed.append(json.loads(req.content)["deposit"])  # upstream commits ...
            sent.set()
            await gate.wait()  # ... and answers only later
            return httpx.Response(201, json={"id": "r-1", "status": "confirmed"})
        return default_upstream(req)
    return up


async def test_cancel_after_commit_replays_without_reexecuting(make_env: MakeEnv) -> None:
    committed: list[int] = []
    gate, sent = asyncio.Event(), asyncio.Event()
    env = make_env(upstream=_blocking_upstream(committed, gate, sent))
    request = asyncio.create_task(
        env.call_tool("reservation.create", ARGS, idempotency_key='"dc1"'))
    await sent.wait()
    request.cancel()  # the agent disconnects mid-flight
    with pytest.raises(asyncio.CancelledError):
        await request
    gate.set()
    await env.app.state.transactions.drain()  # the detached call finished and stored its result
    retry = await env.call_tool("reservation.create", ARGS, idempotency_key='"dc1"')
    assert retry.status_code == 200 and retry.headers["idempotent-replayed"] == "true"
    assert "aci-receipt" in retry.headers
    assert committed == [1000]


async def test_retry_while_detached_call_runs_is_in_flight(make_env: MakeEnv) -> None:
    committed: list[int] = []
    gate, sent = asyncio.Event(), asyncio.Event()
    env = make_env(upstream=_blocking_upstream(committed, gate, sent))
    request = asyncio.create_task(
        env.call_tool("reservation.create", ARGS, idempotency_key='"dc2"'))
    await sent.wait()
    request.cancel()
    busy = await env.call_tool("reservation.create", ARGS, idempotency_key='"dc2"')
    assert busy.status_code == 409  # never aborted, so never re-executed
    gate.set()
    await env.app.state.transactions.drain()
    assert committed == [1000]


async def test_cancel_before_upstream_releases_key(
    env: Env, monkeypatch: pytest.MonkeyPatch
) -> None:
    started = asyncio.Event()

    async def hang(**_kw: Any) -> Any:
        started.set()
        await asyncio.Event().wait()

    monkeypatch.setattr(env.ciba, "request_approval", hang)
    request = asyncio.create_task(
        env.call_tool("reservation.create", ARGS, idempotency_key='"dc3"'))
    await started.wait()
    request.cancel()  # still in CIBA: nothing was sent upstream
    with pytest.raises(asyncio.CancelledError):
        await request
    monkeypatch.undo()
    retry = await env.call_tool("reservation.create", ARGS, idempotency_key='"dc3"')
    assert retry.status_code == 200 and "idempotent-replayed" not in retry.headers
    assert posts(env) == 1


async def test_drain_timeout_cancels_and_keeps_key_in_flight(
    make_env: MakeEnv, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    import aci_gateway.transaction as tx

    committed: list[int] = []
    gate, sent = asyncio.Event(), asyncio.Event()
    env = make_env(upstream=_blocking_upstream(committed, gate, sent))
    request = asyncio.create_task(
        env.call_tool("reservation.create", ARGS, idempotency_key='"dc4"'))
    await sent.wait()
    request.cancel()
    monkeypatch.setattr(tx, "DRAIN_SLACK_S", -env.app.state.config.upstream.timeout_s)
    await env.app.state.transactions.drain()  # shutdown cannot wait: cancel
    assert "ALARM detached_cancelled" in caplog.text
    await asyncio.sleep(0)
    retry = await env.call_tool("reservation.create", ARGS, idempotency_key='"dc4"')
    assert retry.status_code == 409  # in flight until its short TTL; never re-executed
    assert committed == [1000]
