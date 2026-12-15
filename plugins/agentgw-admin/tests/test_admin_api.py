"""Admin API endpoints against a real gateway (observability queries + ConfigManager)."""

from __future__ import annotations

from dataclasses import replace
from typing import Any

import httpx
import pytest

from agentgw_admin.app import build_admin_app
from agentgw_admin.config import AdminConfig

from conftest import EDITOR_TOKEN, Admin, admin_block

NEW_TOOL = {"scope": "aci:read", "rest": {"method": "GET", "path": "/specials"}}


@pytest.mark.parametrize("path", ["/admin/api/overview", "/admin/api/events",
                                  "/admin/api/agents", "/admin/api/directories",
                                  "/admin/api/receipts", "/admin/api/usage"])
async def test_observability_reads(admin: Admin, path: str) -> None:
    resp = await admin.get(path)
    assert resp.status_code == 200, resp.text
    assert resp.headers["content-type"].startswith("application/json")


async def test_timeseries_and_bad_arguments(admin: Admin) -> None:
    ok = await admin.get("/admin/api/timeseries", metric="requests", window="1h")
    assert ok.status_code == 200 and isinstance(ok.json(), list)
    for params in ({"metric": "nope"}, {"window": "2y"}, {"step": "0"}):
        bad = await admin.get("/admin/api/timeseries", **params)
        assert bad.status_code == 400 and bad.json()["error"] == "agentgw_admin_bad_request"
    bad_usage = await admin.get("/admin/api/usage", group_by="nope")
    assert bad_usage.status_code == 400


async def test_receipts_lookup_and_verify(admin: Admin) -> None:
    missing = await admin.get("/admin/api/receipts/r-nope")
    assert missing.status_code == 404
    assert (await admin.get("/admin/api/receipts/" + "x" * 200)).status_code == 404
    verify = await admin.send("POST", "/admin/api/receipts/verify", {})
    assert verify.status_code == 200 and verify.json()["ok"] is True
    bad = await admin.send("POST", "/admin/api/receipts/verify", {"from_id": 5})
    assert bad.status_code == 400
    assert (await admin.send("POST", "/admin/api/receipts/verify", [1])).status_code == 400


async def test_metrics_exposition(admin: Admin) -> None:
    resp = await admin.get("/metrics")
    assert resp.status_code == 200 and "agentgw_build_info" in resp.text
    assert resp.headers["content-type"].startswith("text/plain")
    assert resp.headers["cache-control"] == "no-store"
    assert (await admin.get("/metrics", token=None)).status_code == 401


async def test_unavailable_observability_is_503(admin: Admin) -> None:
    ctx = replace(admin.ctx, queries=None, metrics=None)
    app = build_admin_app(ctx, AdminConfig.model_validate(admin_block()))
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app),
                                 base_url="http://a") as client:
        for path in ("/admin/api/overview", "/metrics"):
            resp = await client.get(path, headers={"authorization": f"Bearer {EDITOR_TOKEN}"})
            assert resp.status_code == 503


async def _current(admin: Admin) -> dict[str, Any]:
    resp = await admin.get("/admin/api/config")
    assert resp.status_code == 200
    assert resp.headers["etag"] == f'"{resp.json()["version_sha"]}"'
    body: dict[str, Any] = resp.json()
    return body


async def test_config_status_is_redacted(admin: Admin) -> None:
    body = await _current(admin)
    assert body["writable"] is True and "tools" in body["editable_sections"]
    assert "upstream" in body["restart_only"]
    assert body["editable"]["tools"]["menu.list"]["scope"] == "aci:read"
    assert "base_dir" not in body["config"]
    schema = (await admin.get("/admin/api/config/schema")).json()
    assert "tools" in schema["properties"]


async def test_validate_apply_history_audit_rollback(admin: Admin) -> None:
    cur = await _current(admin)
    tools = {**cur["editable"]["tools"], "specials.list": NEW_TOOL}
    check = await admin.send("POST", "/admin/api/config/validate", {"config": {"tools": tools}})
    assert check.json()["ok"] is True and "specials.list" in check.json()["diff"]
    stale = await admin.send("PUT", "/admin/api/config", {"config": {"tools": tools},
                                                         "comment": "add"})
    assert stale.status_code == 412 and stale.json()["version_sha"] == cur["version_sha"]
    applied = await admin.send("PUT", "/admin/api/config",
                               {"config": {"tools": tools}, "comment": "add specials"},
                               **{"if-match": f'"{cur["version_sha"]}"'})
    assert applied.status_code == 200, applied.text
    new_sha = applied.json()["version_sha"]
    history = (await admin.get("/admin/api/config/history")).json()
    assert history[0]["sha"] == new_sha and history[0]["author"] == "platform"
    version = (await admin.get(f"/admin/api/config/history/{cur['version_sha']}")).json()
    assert "specials.list" not in version["config"]["tools"]
    audit = (await admin.get("/admin/api/audit")).json()
    assert audit["items"][0]["author"] == "platform" and audit["items"][0]["comment"]
    assert (await admin.get("/admin/api/audit/verify")).json()["ok"] is True
    back = await admin.send("POST", "/admin/api/config/rollback",
                            {"sha": cur["version_sha"], "comment": "undo"},
                            **{"if-match": new_sha})
    assert back.status_code == 200
    assert "specials.list" not in (await _current(admin))["editable"]["tools"]
    events = (await admin.get("/admin/api/events", kind="config_change")).json()
    assert len(events) == 2


async def test_invalid_change_returns_field_errors(admin: Admin) -> None:
    cur = await _current(admin)
    bad = {"tools": {"x": {"scope": "nope", "rest": {"method": "GET", "path": "/"}}}}
    resp = await admin.send("PUT", "/admin/api/config", {"config": bad, "comment": "c"},
                            **{"if-match": cur["version_sha"]})
    assert resp.status_code == 422 and resp.json()["errors"]
    restart = await admin.send("POST", "/admin/api/config/validate",
                               {"config": {"upstream": {}}})
    assert restart.json()["errors"][0]["path"] == "upstream"
    unknown = await admin.get("/admin/api/config/history/" + "0" * 64)
    assert unknown.status_code == 404
    roll = await admin.send("POST", "/admin/api/config/rollback",
                            {"sha": "0" * 64, "comment": "x"}, **{"if-match": cur["version_sha"]})
    assert roll.status_code == 404


@pytest.mark.parametrize(("body", "status"), [
    ({"config": {}}, 400),  # comment missing
    ({"config": {}, "comment": "x" * 501}, 400),
    ({"comment": "c"}, 400),  # config missing
    ({"config": [], "comment": "c"}, 400),
    ({"comment": "c", "config": {}, "pad": "x" * (1024 * 1024)}, 413),
])
async def test_put_body_rules(admin: Admin, body: Any, status: int) -> None:
    resp = await admin.send("PUT", "/admin/api/config", body)
    assert resp.status_code == status


async def test_body_format_rules(admin: Admin) -> None:
    auth = {"authorization": f"Bearer {EDITOR_TOKEN}"}
    text = await admin.client.post("/admin/api/config/validate", content=b"{}",
                                   headers={**auth, "content-type": "text/plain"})
    assert text.status_code == 415
    broken = await admin.client.post("/admin/api/config/validate", content=b"{nope",
                                     headers={**auth, "content-type": "application/json"})
    assert broken.status_code == 400
    nan = await admin.client.post("/admin/api/config/validate", content=b'{"config": NaN}',
                                  headers={**auth, "content-type": "application/json"})
    assert nan.status_code == 400
    no_cfg = await admin.send("POST", "/admin/api/config/validate", {})
    assert no_cfg.status_code == 400
    no_sha = await admin.send("POST", "/admin/api/config/rollback", {"comment": "c"})
    assert no_sha.status_code == 400
