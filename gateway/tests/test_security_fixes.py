"""Regression tests for docs/reviews/gateway-security-review-phase1.md (R1, R6-R9, R11)."""

from __future__ import annotations

import asyncio
import json
from collections.abc import AsyncIterator
from typing import Any

import httpx
import pytest

from aci_gateway.receipts import ReceiptIssuer
from aci_gateway.state import StateStoreError
from conftest import DIRECTORY_URL, Env, MakeEnv

ARGS = {"date": "2026-12-24", "party_size": 2, "deposit": 30000}


# --- R1: strict JSON, nothing reaches the upstream; receipt failure is metered, not a 500 ---

@pytest.mark.parametrize("value", [b"NaN", b"Infinity", b"-Infinity", b"1e999", b'"\\ud800"',
                                   b"1" + b"0" * 400])
async def test_r1_non_standard_json_rejected(env: Env, value: bytes) -> None:
    body = (b'{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":'
            b'"reservation.create","arguments":{"date":"d","party_size":2,"deposit":' + value
            + b"}}}")
    resp = await env.post_raw(body)
    assert resp.status_code == 400
    assert resp.json()["error"] == "aci_bad_request"
    assert env.upstream_requests == []


async def test_r1_receipt_failure_is_metered_and_flagged(
    env: Env, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    async def broken(*_a: Any, **_k: Any) -> str:
        raise RuntimeError("signing key unavailable")

    monkeypatch.setattr(ReceiptIssuer, "issue", broken)
    resp = await env.call_tool("reservation.create", ARGS, idempotency_key='"rf-1"')
    assert resp.status_code == 200
    assert resp.headers["aci-receipt-status"] == "failed"
    assert resp.json()["result"]["_meta"]["aci/receipt_status"] == "failed"
    assert [u.status for u in env.app.state.db.list_usage()] == ["receipt_failed"]
    assert "ALARM receipt_failed" in caplog.text
    replay = await env.call_tool("reservation.create", ARGS, idempotency_key='"rf-1"')
    assert replay.headers["idempotent-replayed"] == "true"  # the mutation is never re-run
    assert len(env.upstream_requests) == 1


# --- R6: input_schema enforced before policy/upstream ---

@pytest.mark.parametrize("args", [{**ARGS, "admin": True}, {**ARGS, "deposit": -1},
                                  {"date": "d"}, {**ARGS, "party_size": "2"}])
async def test_r6_arguments_validated(env: Env, args: dict[str, Any]) -> None:
    resp = await env.call_tool("reservation.create", args)
    assert resp.json()["error"]["code"] == -32602
    assert env.upstream_requests == [] and env.ciba.requests == []


def test_r6_invalid_schema_rejected_at_config(tmp_path: Any, keys: Any) -> None:
    from aci_gateway.config import GatewayConfig
    from conftest import base_config

    raw = base_config(tmp_path, keys)
    raw["tools"]["reservation.search"]["input_schema"] = {"type": "nope"}
    with pytest.raises(ValueError, match="input_schema"):
        GatewayConfig.model_validate(raw)


# --- R7 (gateway part): directory errors never leak details to the client ---

async def test_r7_directory_error_message_is_generic(env: Env) -> None:
    env.fetcher.directories.pop(DIRECTORY_URL)
    resp = await env.rpc("ping")
    assert resp.status_code == 401
    assert resp.json()["message"] == "agent key directory unavailable"
    env.fetcher.blocked.add(DIRECTORY_URL)
    resp = await env.rpc("ping")
    assert DIRECTORY_URL not in resp.json()["message"]


# --- R8: a rate-limited request does not burn its nonce ---

async def test_r8_rate_limit_before_nonce(make_env: MakeEnv) -> None:
    env = make_env(lambda c: c["limits"].update(rpm_per_agent=1))
    assert (await env.rpc("ping")).status_code == 200
    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "ping"}).encode()
    headers = env.auth_headers(body, nonce="n-r8")
    assert (await env.client.post("/mcp", content=body, headers=headers)).status_code == 429
    env.clock.now += 60
    headers = env.auth_headers(body, nonce="n-r8")
    assert (await env.client.post("/mcp", content=body, headers=headers)).status_code == 200


# --- R9: only agent-caused input errors are billable ---

@pytest.mark.parametrize(("status", "http", "usage", "price"), [
    (409, 200, "tool_error", 50), (422, 200, "tool_error", 50),
    (401, 502, "upstream_error", 0), (403, 502, "upstream_error", 0),
    (429, 502, "upstream_error", 0),
])
async def test_r9_rest_classification(
    make_env: MakeEnv, status: int, http: int, usage: str, price: int
) -> None:
    env = make_env(upstream=lambda _r: httpx.Response(status, json={"error": "x"}))
    resp = await env.call_tool("reservation.create", ARGS)
    assert resp.status_code == http
    rec = env.app.state.db.list_usage()[-1]
    assert (rec.status, rec.price_krw) == (usage, price)


# --- R11: bounded upstream responses ---

class _Stream(httpx.AsyncByteStream):
    def __init__(self, chunks: list[bytes], then_hang: bool = True) -> None:
        self._chunks = chunks
        self._hang = then_hang

    async def __aiter__(self) -> AsyncIterator[bytes]:
        for chunk in self._chunks:
            yield chunk
        while self._hang:
            await asyncio.sleep(0.01)
            yield b": keep-alive\n\n"


def _mcp(timeout: float = 5.0, max_bytes: int | None = None) -> Any:
    def cfg(c: dict[str, Any]) -> None:
        c["upstream"] = {"type": "mcp", "url": "http://mcp.test/mcp", "timeout_s": timeout}
        if max_bytes is not None:
            c["upstream"]["max_response_bytes"] = max_bytes
    return cfg


def _sse_response(stream: _Stream) -> httpx.Response:
    return httpx.Response(200, headers={"content-type": "text/event-stream"}, stream=stream)


async def test_r11_sse_stops_at_matching_id(make_env: MakeEnv) -> None:
    def upstream(req: httpx.Request) -> httpx.Response:
        msg_id = json.loads(req.content)["id"]
        events = [b'data: {"jsonrpc":"2.0","method":"notifications/progress"}\n\n',
                  b'data: {"jsonrpc":"2.0","id":"other","result":{}}\n\n',
                  json.dumps({"jsonrpc": "2.0", "id": msg_id, "result": {"ok": 1}})
                  .encode().join([b"data: ", b"\r\n\r\n"])]
        return _sse_response(_Stream(events))

    env = make_env(_mcp(), upstream=upstream)
    resp = await asyncio.wait_for(env.rpc("ping", msg_id=7), timeout=2)
    assert resp.json() == {"jsonrpc": "2.0", "id": 7, "result": {"ok": 1}}


async def test_r11_total_deadline(make_env: MakeEnv) -> None:
    env = make_env(_mcp(timeout=0.2), upstream=lambda _r: _sse_response(_Stream([])))
    resp = await asyncio.wait_for(env.rpc("ping"), timeout=2)
    assert resp.status_code == 504


async def test_r11_byte_cap(make_env: MakeEnv) -> None:
    env = make_env(_mcp(max_bytes=1024), upstream=lambda _r: _sse_response(_Stream([])))
    resp = await asyncio.wait_for(env.rpc("ping"), timeout=2)
    assert resp.status_code == 502
    assert "too large" in resp.json()["message"]
    big = make_env(lambda c: c["upstream"].update(max_response_bytes=64),
                   upstream=lambda _r: httpx.Response(200, json={"slots": ["x" * 100]}))
    assert (await big.call_tool("reservation.search", {"date": "d"})).status_code == 502


async def test_r11_mcp_202_for_request_is_upstream_error(make_env: MakeEnv) -> None:
    env = make_env(_mcp(), upstream=lambda _r: httpx.Response(202))
    resp = await env.call_tool("reservation.search", {"date": "d"})
    assert resp.status_code == 502
    assert env.app.state.db.list_usage()[-1].status == "upstream_unknown"  # P1: may have run


# --- state backend failure -> 503 ---

async def test_state_store_error_is_503(env: Env, monkeypatch: pytest.MonkeyPatch) -> None:
    async def down(*_a: Any, **_k: Any) -> Any:
        raise StateStoreError("redis down")

    monkeypatch.setattr(env.store, "rate_limit", down)
    resp = await env.rpc("ping")
    assert resp.status_code == 503
    assert resp.json()["error"] == "aci_unavailable"
    assert resp.headers["retry-after"] == "1"
