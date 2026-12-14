"""mcp upstream mode: forwarding, SSE decoding, tools/list filtering, receipts."""

from __future__ import annotations

import json
from typing import Any

import httpx
import pytest

from aci_gateway import errors
from aci_gateway.upstream.mcp import parse_sse_messages, pick_response
from conftest import Env, MakeEnv

UPSTREAM_TOOLS = [
    {"name": "reservation.search", "inputSchema": {"type": "object"}},
    {"name": "reservation.create", "inputSchema": {"type": "object"}},
    {"name": "internal.admin", "inputSchema": {"type": "object"}},
]


def _mcp_mode(cfg: dict[str, Any]) -> None:
    cfg["upstream"] = {"type": "mcp", "url": "http://mcp.test/mcp", "timeout_s": 5}


def _sse(*messages: dict[str, Any]) -> httpx.Response:
    text = "".join(f"event: message\ndata: {json.dumps(m)}\n\n" for m in messages)
    return httpx.Response(200, text=": comment\ndata: not-json\n\n" + text,
                          headers={"content-type": "text/event-stream"})


def mcp_upstream(request: httpx.Request) -> httpx.Response:
    msg = json.loads(request.content)
    method, msg_id = msg["method"], msg.get("id")
    session = {"mcp-session-id": "sess-1"}
    if "id" not in msg:
        return httpx.Response(202, headers=session)
    if method == "initialize":
        return httpx.Response(200, json={"jsonrpc": "2.0", "id": msg_id,
                                         "result": {"protocolVersion": "2025-06-18"}},
                              headers=session)
    if method == "tools/list":
        return _sse({"jsonrpc": "2.0", "method": "notifications/progress"},
                    {"jsonrpc": "2.0", "id": msg_id, "result": {"tools": UPSTREAM_TOOLS}})
    if method == "tools/call":
        code = {"bad": -32000, "invalid": -32602}.get(msg["params"]["arguments"]["date"])
        if code is not None:
            return httpx.Response(200, json={"jsonrpc": "2.0", "id": msg_id,
                                             "error": {"code": code, "message": "nope"}})
        result = {"content": [{"type": "text", "text": "ok"}],
                  "structuredContent": {"status": "confirmed"}, "_meta": {"x": 1}}
        return _sse({"jsonrpc": "2.0", "id": msg_id, "result": result})
    return httpx.Response(200, json={"jsonrpc": "2.0", "id": msg_id, "result": {"echo": method}})


@pytest.fixture
def mcp_env(make_env: MakeEnv) -> Env:
    return make_env(_mcp_mode, upstream=mcp_upstream)


async def test_initialize_forwarded_with_session(mcp_env: Env) -> None:
    resp = await mcp_env.rpc("initialize", {"protocolVersion": "2025-06-18"},
                             extra={"Mcp-Session-Id": "client-sess"})
    assert resp.json()["result"]["protocolVersion"] == "2025-06-18"
    assert resp.headers["mcp-session-id"] == "sess-1"
    up = mcp_env.upstream_requests[-1]
    assert up.headers["mcp-session-id"] == "client-sess"
    assert up.headers["x-aci-user"] == "user-8f2c"
    assert "authorization" not in up.headers and "signature" not in up.headers


async def test_notification_forwarded(mcp_env: Env) -> None:
    resp = await mcp_env.rpc("notifications/initialized", msg_id=None)
    assert resp.status_code == 202
    assert len(mcp_env.upstream_requests) == 1


async def test_tools_list_filtered_from_sse(mcp_env: Env) -> None:
    resp = await mcp_env.rpc("tools/list", token=mcp_env.token(scope="aci:read"))
    assert [t["name"] for t in resp.json()["result"]["tools"]] == ["reservation.search"]
    resp = await mcp_env.rpc("tools/list")
    names = [t["name"] for t in resp.json()["result"]["tools"]]
    assert names == ["reservation.search", "reservation.create"]


async def test_unmapped_methods_not_forwarded(mcp_env: Env) -> None:
    """R4: methods outside the allow-list are -32601 and never reach the upstream."""
    resp = await mcp_env.rpc("resources/list")
    assert resp.json()["error"]["code"] == -32601
    assert mcp_env.upstream_requests == []


async def test_mapped_method_scope_checked_and_metered(make_env: MakeEnv) -> None:
    """R4: config `methods` maps extra MCP methods to a scope."""
    def cfg(c: dict[str, Any]) -> None:
        _mcp_mode(c)
        c["methods"] = {"resources/list": "aci:cancel"}

    env = make_env(cfg, upstream=mcp_upstream)
    resp = await env.rpc("resources/list")
    assert resp.json()["result"] == {"echo": "resources/list"}
    resp = await env.rpc("resources/list", token=env.token(scope="aci:read"))
    assert resp.status_code == 403
    usage = [(u.tool, u.status) for u in env.app.state.db.list_usage()]
    assert usage == [("resources/list", "ok"), ("resources/list", "denied")]


async def test_tools_call_notification_rejected(mcp_env: Env) -> None:
    """R3: an id-less tools/call must not bypass policy, metering and receipts."""
    resp = await mcp_env.rpc("tools/call", {"name": "reservation.create", "arguments": {}},
                             msg_id=None)
    assert resp.status_code == 400
    assert mcp_env.upstream_requests == []


def test_methods_config_validation(tmp_path: Any, keys: Any) -> None:
    from aci_gateway.config import GatewayConfig
    from conftest import base_config

    for methods in ({"resources/read": "nope"}, {"tools/call": "aci:read"},
                    {"notifications/x": "aci:read"}):
        raw = base_config(tmp_path, keys)
        raw["methods"] = methods
        with pytest.raises(ValueError):
            GatewayConfig.model_validate(raw)


async def test_tools_call_with_receipt(mcp_env: Env) -> None:
    resp = await mcp_env.call_tool("reservation.create", {"date": "2026-12-24", "party_size": 2, "deposit": 30000})
    result = resp.json()["result"]
    assert result["_meta"]["x"] == 1
    assert result["_meta"]["aci/receipt"] == resp.headers["aci-receipt"]
    usage = mcp_env.app.state.db.list_usage()
    assert (usage[0].status, usage[0].price_krw) == ("ok", 50)


@pytest.mark.parametrize(("date", "code", "status", "price"),
                         [("bad", -32000, "upstream_error", 0), ("invalid", -32602, "tool_error", 50)])
async def test_tools_call_upstream_jsonrpc_error(
    mcp_env: Env, date: str, code: int, status: str, price: int
) -> None:
    """R9: only upstream -32602 is a billable tool_error; other JSON-RPC errors are not billed."""
    args = {"date": date, "party_size": 2, "deposit": 1}
    resp = await mcp_env.call_tool("reservation.create", args)
    assert resp.json()["error"] == {"code": code, "message": "nope"}
    assert "aci-receipt" not in resp.headers
    usage = mcp_env.app.state.db.list_usage()[0]
    assert (usage.status, usage.price_krw) == (status, price)


async def test_unconfigured_tool_never_reaches_upstream(mcp_env: Env) -> None:
    resp = await mcp_env.call_tool("internal.admin", {})
    assert resp.json()["error"]["code"] == -32602
    assert mcp_env.upstream_requests == []


@pytest.mark.parametrize(
    "response",
    [httpx.Response(503), httpx.Response(400), httpx.Response(200, text="not json"),
     httpx.Response(200, json=[1]),
     httpx.Response(200, text="data: {}\n\n", headers={"content-type": "text/event-stream"})],
)
async def test_bad_upstream_responses(make_env: MakeEnv, response: httpx.Response) -> None:
    env = make_env(_mcp_mode, upstream=lambda _req: response)
    resp = await env.rpc("ping")
    assert resp.status_code == 502
    assert resp.json()["error"] == "aci_upstream_error"


@pytest.mark.parametrize(("exc", "status", "metered"),
                         [(httpx.ConnectError("x"), 502, "upstream_error"),
                          (httpx.ReadTimeout("x"), 504, "upstream_unknown")])
async def test_upstream_transport_errors(
    make_env: MakeEnv, exc: Exception, status: int, metered: str
) -> None:
    def boom(_req: httpx.Request) -> httpx.Response:
        raise exc

    env = make_env(_mcp_mode, upstream=boom)
    assert (await env.rpc("ping")).status_code == status
    resp = await env.call_tool("reservation.search", {})
    assert resp.status_code == status
    assert resp.json()["error"] == "aci_upstream_error"  # read-only tools keep the plain code
    assert env.app.state.db.list_usage()[0].status == metered


def test_sse_helpers() -> None:
    text = 'data: {"id": 1,\ndata:  "result": {}}\n\nevent: x\ndata: [1]\n\n'
    msgs = parse_sse_messages(text)
    assert msgs == [{"id": 1, "result": {}}]
    assert pick_response(msgs, 1) == {"id": 1, "result": {}}
    with pytest.raises(errors.AciError):
        pick_response(msgs, 2)
