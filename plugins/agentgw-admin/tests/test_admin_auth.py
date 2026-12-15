"""Admin auth, roles, failure limit, security headers, static serving, token CLI."""

from __future__ import annotations

from pathlib import Path

import httpx
import pytest
from pydantic import ValidationError

from agentgw_admin.__main__ import main as cli_main
from agentgw_admin.app import build_admin_app
from agentgw_admin.auth import FailureLimiter, TokenAuth, token_digest
from agentgw_admin.config import AdminConfig, TokenEntry
from agentgw_admin.security import CSP

from conftest import EDITOR_TOKEN, VIEWER_TOKEN, Admin, admin_block


async def test_session_reports_name_and_role(admin: Admin) -> None:
    resp = await admin.get("/admin/api/session")
    assert resp.json() == {"name": "ops-oncall", "role": "viewer"}
    resp = await admin.get("/admin/api/session", token=EDITOR_TOKEN)
    assert resp.json() == {"name": "platform", "role": "editor"}


@pytest.mark.parametrize("header", [None, "Bearer wrong", "Basic abc", "Bearer ", "Bearer " +
                                    "x" * 600])
async def test_missing_or_bad_token_is_401(admin: Admin, header: str | None) -> None:
    headers = {"authorization": header} if header is not None else {}
    resp = await admin.client.get("/admin/api/session", headers=headers)
    assert resp.status_code == 401
    assert resp.json()["error"] == "agentgw_admin_unauthorized"
    assert resp.headers["www-authenticate"].startswith("Bearer")


async def test_viewer_cannot_change_config(admin: Admin) -> None:
    for method, path in (("POST", "/admin/api/config/validate"), ("PUT", "/admin/api/config"),
                         ("POST", "/admin/api/config/rollback")):
        resp = await admin.send(method, path, {"config": {}}, token=VIEWER_TOKEN)
        assert resp.status_code == 403 and resp.json()["error"] == "agentgw_admin_forbidden"


async def test_failures_are_rate_limited_per_ip(admin: Admin, caplog: pytest.LogCaptureFixture
                                                ) -> None:
    for _ in range(10):
        assert (await admin.get("/admin/api/session", token="nope")).status_code == 401
    blocked = await admin.get("/admin/api/session", token="nope")
    assert blocked.status_code == 429 and int(blocked.headers["retry-after"]) >= 1
    assert (await admin.get("/admin/api/session", token=None)).status_code == 429
    assert VIEWER_TOKEN not in caplog.text and "nope" not in caplog.text


def test_failure_window_slides() -> None:
    now = [0.0]
    limiter = FailureLimiter(2, clock=lambda: now[0])
    limiter.record_failure("a")
    limiter.record_failure("a")
    assert limiter.retry_after("a") == 60 and limiter.retry_after("b") is None
    now[0] = 61.0
    assert limiter.retry_after("a") is None


def test_token_auth_constant_time_lookup() -> None:
    auth = TokenAuth((TokenEntry(name="a", role="viewer", sha256=token_digest("t1")),))
    assert auth.authenticate("bearer t1") is not None
    assert auth.authenticate(None) is None and auth.authenticate("Bearer t2") is None


@pytest.mark.parametrize("block", [
    {"tokens": []},
    {"tokens": [{"name": "a", "role": "viewer", "sha256": "0" * 64},
                {"name": "a", "role": "editor", "sha256": "1" * 64}]},
    {"tokens": [{"name": "a", "role": "viewer", "sha256": "0" * 64},
                {"name": "b", "role": "editor", "sha256": "0" * 64}]},
    {"tokens": [{"name": "a", "role": "root", "sha256": "0" * 64}]},
    {"tokens": [{"name": "a b", "role": "viewer", "sha256": "0" * 64}]},
    {"tokens": [{"name": "a", "role": "viewer", "sha256": "plaintext-token"}]},
])
def test_admin_config_rejects(block: dict[str, object]) -> None:
    with pytest.raises(ValidationError):
        AdminConfig.model_validate(block)


async def test_security_headers_everywhere(admin: Admin) -> None:
    for path, token in (("/admin/api/session", VIEWER_TOKEN), ("/admin/api/session", None),
                        ("/admin/", None), ("/admin/api/nope", VIEWER_TOKEN)):
        resp = await admin.get(path, token=token)
        assert resp.headers["content-security-policy"] == CSP
        assert resp.headers["x-content-type-options"] == "nosniff"
        assert resp.headers["referrer-policy"] == "no-referrer"
        assert resp.headers["x-frame-options"] == "DENY"
    api = await admin.get("/admin/api/session")
    assert api.headers["cache-control"] == "no-store"


async def test_static_spa_serving(admin: Admin) -> None:
    for path in ("/", "/admin"):
        resp = await admin.client.get(path)
        assert resp.status_code == 308 and resp.headers["location"] == "/admin/"
    index = await admin.client.get("/admin/")
    assert "console" in index.text and index.headers["cache-control"] == "no-cache"
    route = await admin.client.get("/admin/settings/tools")  # SPA client-side route
    assert route.text == index.text
    asset = await admin.client.get("/admin/assets/app-1234.js")
    assert "immutable" in asset.headers["cache-control"]
    for missing in ("/admin/assets/nope.js", "/admin/..%2f..%2fgateway.yaml",
                    "/admin/../gateway.yaml"):
        resp = await admin.client.get(missing)
        assert resp.status_code == 404 or "console" in resp.text
        assert "public_base_url" not in resp.text
    unknown = await admin.get("/admin/api/does-not-exist")
    assert unknown.status_code == 404 and unknown.json()["error"] == "agentgw_admin_not_found"


async def test_placeholder_without_built_spa(admin: Admin, tmp_path: Path) -> None:
    app = build_admin_app(admin.ctx, AdminConfig.model_validate(admin_block()),
                          static_dir=tmp_path / "empty")
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app),
                                 base_url="http://a") as client:
        resp = await client.get("/admin/")
    assert "pnpm build" in resp.text and "<script" not in resp.text


def test_token_cli_prints_token_once_with_digest(capsys: pytest.CaptureFixture[str]) -> None:
    assert cli_main(["token", "--name", "ops", "--role", "editor"]) == 0
    out = capsys.readouterr().out
    token = out.split("\n")[1].strip()
    assert token.startswith("agentgw_adm_") and len(token) > 40
    assert f'"sha256": "{token_digest(token)}"' in out and '"role": "editor"' in out
    with pytest.raises(SystemExit):
        cli_main(["token", "--name", "bad name"])
