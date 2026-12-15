"""End-to-end POST /mcp behaviour in rest upstream mode (happy paths + error table)."""

from __future__ import annotations

import json

import agentgw_core
import httpx
import pytest

from conftest import RESOURCE, Env, MakeEnv


async def test_initialize_ping_and_notification(env: Env) -> None:
    resp = await env.rpc("initialize", {"protocolVersion": "2025-03-26"})
    assert resp.status_code == 200
    result = resp.json()["result"]
    assert result["protocolVersion"] == "2025-03-26"
    assert result["serverInfo"]["name"] == "예시레스토랑"
    assert resp.headers["aci-request-id"].startswith("req_")

    resp = await env.rpc("initialize", {"protocolVersion": "1999-01-01"}, msg_id=2)
    assert resp.json()["result"]["protocolVersion"] == "2025-06-18"

    resp = await env.rpc("ping", msg_id=3)
    assert resp.json() == {"jsonrpc": "2.0", "id": 3, "result": {}}

    resp = await env.rpc("notifications/initialized", msg_id=None)
    assert resp.status_code == 202


async def test_tools_list_filtered_by_scope(env: Env) -> None:
    resp = await env.rpc("tools/list", token=env.token(scope="aci:read"))
    tools = resp.json()["result"]["tools"]
    assert [t["name"] for t in tools] == ["reservation.search"]
    assert tools[0]["inputSchema"]["properties"]["date"]["type"] == "string"
    assert tools[0]["annotations"]["readOnlyHint"] is True

    resp = await env.rpc("tools/list")
    names = {t["name"] for t in resp.json()["result"]["tools"]}
    assert names == {"reservation.search", "reservation.create", "reservation.cancel"}


async def test_search_forwards_query_and_identity_headers(env: Env) -> None:
    resp = await env.call_tool("reservation.search", {"date": "2026-12-24", "party_size": 2})
    assert resp.status_code == 200
    result = resp.json()["result"]
    assert result["structuredContent"]["slots"] == ["18:00", "19:30"]
    assert json.loads(result["content"][0]["text"])["date"] == "2026-12-24"
    assert "aci-receipt" not in resp.headers
    up = env.upstream_requests[-1]
    assert up.method == "GET"
    assert up.url.params["party_size"] == "2"
    assert up.headers["x-aci-user"] == "user-8f2c"
    assert up.headers["x-aci-agent"] == "https://agent.example"
    assert up.headers["x-aci-scopes"] == "aci:cancel aci:purchase aci:read"
    assert up.headers["x-aci-request-id"] == resp.headers["aci-request-id"]
    for leaked in ("authorization", "signature", "signature-input", "signature-agent"):
        assert leaked not in up.headers


async def test_create_returns_chained_receipts(env: Env) -> None:
    args = {"date": "2026-12-24", "time": "19:30", "party_size": 2, "deposit": 30000}
    first = await env.call_tool("reservation.create", args)
    assert first.status_code == 200
    result = first.json()["result"]
    jws = result["_meta"]["aci/receipt"]
    assert first.headers["aci-receipt"] == jws
    assert json.loads(env.upstream_requests[-1].content) == args

    keys_doc = (await env.client.get("/.well-known/aci-receipt-keys.json")).json()
    header, payload = agentgw_core.jws_verify(jws, json.dumps(keys_doc), ["EdDSA"])
    assert json.loads(header)["typ"] == "aci-receipt+jwt"
    receipt = json.loads(payload)
    assert receipt["tool"] == "reservation.create"
    assert receipt["user"] == "user-8f2c"
    assert receipt["agent"] == "https://agent.example"
    assert receipt["delegation"] == ["agent:planner@agent.example", "agent:booking@agent.example"]
    assert receipt["amount"] == {"currency": "KRW", "value": 30000}
    assert receipt["result"] == "confirmed"
    assert receipt["billing"] == {"unit": "tool_call", "price_krw": 50}
    assert receipt["prev"] is None
    expected_hash = agentgw_core.sha256_hex(agentgw_core.canonical_json(json.dumps(args)).encode())
    assert receipt["args_sha256"] == expected_hash

    second = await env.call_tool("reservation.create", args, msg_id=2)
    jws2 = second.json()["result"]["_meta"]["aci/receipt"]
    _, payload2 = agentgw_core.jws_verify(jws2, json.dumps(keys_doc), ["EdDSA"])
    assert json.loads(payload2)["prev"] == agentgw_core.sha256_b64url(jws.encode())
    assert len(env.app.state.db.list_receipts()) == 2


async def test_cancel_fills_path_template(env: Env) -> None:
    resp = await env.call_tool("reservation.cancel", {"reservation_id": "r/1 x"})
    assert resp.status_code == 200
    assert env.upstream_requests[-1].url.raw_path == b"/reservations/r%2F1%20x"
    assert "aci-receipt" in resp.headers


async def test_upstream_4xx_is_tool_error_without_receipt(env: Env) -> None:
    resp = await env.call_tool("reservation.create", {"date": "2026-12-24", "party_size": 20, "deposit": 1})
    result = resp.json()["result"]
    assert result["isError"] is True
    assert "_meta" not in result and "aci-receipt" not in resp.headers
    usage = env.app.state.db.list_usage()
    assert [(u.status, u.price_krw) for u in usage] == [("tool_error", 50)]  # agent-caused: billed


async def test_metering_records_ok_with_price(env: Env) -> None:
    await env.call_tool("reservation.search", {"date": "2026-12-24"})
    await env.call_tool("reservation.create", {"date": "d", "party_size": 2, "deposit": 1000}, msg_id=2)
    usage = env.app.state.db.list_usage()
    assert [(u.tool, u.status, u.price_krw, u.unit) for u in usage] == [
        ("reservation.search", "ok", 0, "tool_call"),
        ("reservation.create", "ok", 50, "tool_call"),
    ]
    assert usage[0].agent == "https://agent.example" and usage[0].user == "user-8f2c"


@pytest.mark.parametrize(
    ("status", "exc", "expected", "error", "metered"),
    [(500, None, 502, "aci_upstream_outcome_unknown", "upstream_unknown"),
     (None, httpx.ConnectError("down"), 502, "aci_upstream_error", "upstream_error"),
     (None, httpx.ReadTimeout("slow"), 504, "aci_upstream_outcome_unknown", "upstream_unknown")],
)
async def test_upstream_failures(
    make_env: MakeEnv, status: int | None, exc: Exception | None, expected: int, error: str,
    metered: str,
) -> None:
    """Upstream failures are not billed (price 0), even for priced scopes; failures after the
    request was sent are reported as outcome unknown for mutating tools (P1)."""
    def upstream(_req: httpx.Request) -> httpx.Response:
        if exc is not None:
            raise exc
        return httpx.Response(status or 500, text="boom")

    env = make_env(upstream=upstream)
    resp = await env.call_tool("reservation.create", {"date": "2026-12-24", "party_size": 2, "deposit": 1})
    assert resp.status_code == expected
    assert resp.json()["error"] == error
    usage = env.app.state.db.list_usage()[0]
    assert (usage.status, usage.price_krw) == (metered, 0)


async def test_unknown_tool_is_jsonrpc_error(env: Env) -> None:
    resp = await env.call_tool("admin.drop_tables", {})
    assert resp.status_code == 200
    assert resp.json()["error"]["code"] == -32602


async def test_invalid_tool_params(env: Env) -> None:
    resp = await env.call_tool("reservation.cancel", {})
    assert resp.json()["error"]["code"] == -32602
    resp = await env.rpc("tools/call", {"name": "reservation.search", "arguments": [1]})
    assert resp.json()["error"]["code"] == -32602
    resp = await env.rpc("tools/call", {"arguments": {}})
    assert resp.json()["error"]["code"] == -32602


async def test_insufficient_scope(env: Env) -> None:
    resp = await env.call_tool("reservation.create", {"date": "2026-12-24", "party_size": 2, "deposit": 1}, token=env.token(scope="aci:read"))
    assert resp.status_code == 403
    body = resp.json()
    assert body["error"] == "aci_insufficient_scope"
    assert body["required_scope"] == "aci:purchase"
    www = resp.headers["www-authenticate"]
    assert 'error="insufficient_scope"' in www and 'scope="aci:purchase"' in www
    assert "resource_metadata=" in www
    usage = env.app.state.db.list_usage()[0]
    assert (usage.status, usage.price_krw) == ("denied", 0)
    assert env.upstream_requests == []


async def test_unknown_method_in_rest_mode(env: Env) -> None:
    resp = await env.rpc("resources/list")
    assert resp.json()["error"]["code"] == -32601


@pytest.mark.parametrize(
    "body",
    [b"[]", b'[{"jsonrpc":"2.0","method":"ping","id":1}]', b"{not json", b'{"jsonrpc":"1.0"}',
     b'{"jsonrpc":"2.0"}', b'{"jsonrpc":"2.0","method":"ping","id":1.5}',
     b'{"jsonrpc":"2.0","method":"ping","id":1,"params":[1]}'],
)
async def test_malformed_jsonrpc(env: Env, body: bytes) -> None:
    resp = await env.post_raw(body)
    assert resp.status_code == 400
    assert resp.json()["error"] == "aci_bad_request"


async def test_body_too_large(env: Env) -> None:
    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "ping", "pad": "x" * 5000}).encode()
    resp = await env.post_raw(body)
    assert resp.status_code == 413
    assert resp.json()["error"] == "aci_bad_request"


async def test_aci_version(env: Env) -> None:
    resp = await env.rpc("ping", extra={"ACI-Version": "9.9"})
    assert resp.status_code == 400
    assert resp.json() == {"error": "aci_version_unsupported",
                           "message": "unsupported ACI-Version", "supported": ["0.2"]}
    resp = await env.rpc("ping", extra={"ACI-Version": "0.2"})
    assert resp.status_code == 200


async def test_rate_limit_per_user(make_env: MakeEnv) -> None:
    env = make_env(lambda c: c["limits"].update(rpm_per_user=2))
    assert (await env.rpc("ping")).status_code == 200
    assert (await env.rpc("ping")).status_code == 200
    resp = await env.rpc("ping")
    assert resp.status_code == 429
    assert resp.json()["error"] == "aci_rate_limited"
    assert int(resp.headers["retry-after"]) >= 1
    other_user = env.token(sub="user-other")
    assert (await env.rpc("ping", token=other_user)).status_code == 200
    env.clock.now += 60
    assert (await env.rpc("ping")).status_code == 200


async def test_rate_limit_per_agent(make_env: MakeEnv) -> None:
    env = make_env(lambda c: c["limits"].update(rpm_per_agent=1))
    assert (await env.rpc("ping")).status_code == 200
    resp = await env.rpc("ping", token=env.token(sub="someone-else"))
    assert resp.status_code == 429
    assert "agent" in resp.json()["message"]


async def test_resource_is_token_audience(env: Env) -> None:
    resp = await env.rpc("ping", token=env.token(aud=["https://other", RESOURCE]))
    assert resp.status_code == 200
