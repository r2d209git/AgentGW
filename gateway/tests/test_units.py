"""Unit tests for pure helpers: JSON Pointer, amount/result extraction, REST mapping."""

from __future__ import annotations

import sqlite3
from pathlib import Path

import httpx
import pytest
from fastapi.testclient import TestClient

from aci_gateway.app import create_app
from aci_gateway.config import AmountConfig, GatewayConfig, RestUpstream, ToolConfig
from aci_gateway.jsonrpc import RpcError
from aci_gateway.policy import tool_descriptor
from aci_gateway.receipts import _MISSING, extract_amount, extract_result, resolve_pointer
from aci_gateway.upstream import CallContext
from aci_gateway.upstream.rest import RestUpstreamClient, fill_path, to_mcp_result, to_query
from conftest import Keys, base_config


def test_resolve_pointer() -> None:
    doc = {"a": {"b/c": [10, {"~k": 2}]}}
    assert resolve_pointer(doc, "") is doc
    assert resolve_pointer(doc, "/a/b~1c/0") == 10
    assert resolve_pointer(doc, "/a/b~1c/1/~0k") == 2
    assert resolve_pointer(doc, "/a/b~1c/9") is _MISSING
    assert resolve_pointer(doc, "/a/x") is _MISSING
    assert resolve_pointer(doc, "a") is _MISSING


def test_extract_amount_and_result() -> None:
    args = {"deposit": 30000, "cur": "USD"}
    assert extract_amount(None, args) is None
    assert extract_amount(AmountConfig(value="/missing"), args) is None
    assert extract_amount(AmountConfig(value="/deposit", currency_const="KRW"), args) == {
        "currency": "KRW", "value": 30000}
    assert extract_amount(AmountConfig(value="/deposit", currency="/cur"), args) == {
        "currency": "USD", "value": 30000}
    tool = ToolConfig(scope="aci:read", result="/status")
    assert extract_result(tool, {"status": "confirmed"}) == "confirmed"
    assert extract_result(tool, {}) == "ok"
    assert extract_result(ToolConfig(scope="aci:read"), {"status": "x"}) == "ok"


def test_fill_path_and_query() -> None:
    assert fill_path("/r/{id}/x", {"id": 7, "q": 1}) == ("/r/7/x", {"q": 1})
    for bad in ({"id": ".."}, {"id": ""}, {"id": None}, {}):
        with pytest.raises(RpcError):
            fill_path("/r/{id}", bad)
    assert to_query({"a": True, "b": False, "c": [1, 2], "d": None, "e": "x"}) == [
        ("a", "true"), ("b", "false"), ("c", "[1,2]"), ("e", "x")]


def test_to_mcp_result_wraps_non_objects() -> None:
    result = to_mcp_result([1, 2], is_error=False)
    assert result["structuredContent"] == {"result": [1, 2]}
    assert "isError" not in result


def test_tool_descriptor_title() -> None:
    desc = tool_descriptor("t", ToolConfig(scope="aci:read", title="Search", mutating=True))
    assert desc["title"] == "Search"
    assert desc["annotations"] == {"readOnlyHint": False}


async def test_rest_non_json_and_empty_bodies() -> None:
    responses = iter([httpx.Response(200, text="plain"), httpx.Response(204)])
    client = httpx.AsyncClient(transport=httpx.MockTransport(lambda _r: next(responses)))
    rest = RestUpstreamClient(RestUpstream(type="rest", base_url="http://u/"), client, (400, 404, 409, 422))
    tool = ToolConfig(scope="aci:read", rest={"method": "POST", "path": "/x"})
    ctx = CallContext("u", "a", frozenset(), "req")
    assert (await rest.call_tool(tool, {}, ctx)).structured == {"text": "plain"}
    assert (await rest.call_tool(tool, {}, ctx)).structured == {}


def test_app_lifespan_closes_resources(tmp_path: Path, keys: Keys) -> None:
    raw = base_config(tmp_path, keys)
    raw["metering"]["db_path"] = ":memory:"
    app = create_app(GatewayConfig.model_validate(raw))
    with TestClient(app, base_url="https://api.example.co.kr") as client:
        assert client.get("/healthz").status_code == 200
    with pytest.raises(sqlite3.ProgrammingError):
        app.state.db.list_usage()
