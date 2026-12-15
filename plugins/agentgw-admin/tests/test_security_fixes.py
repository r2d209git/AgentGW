"""Regression tests for the admin-console security review (plugin side: A4 API, A6).

Ported from secreview's PoCs (p4/admin/test_admin_plugin.py::test_e_lockout_blocks_valid_tokens
and p4/test_admin_core.py::test_c_rollback_downgrades_silently); they assert the FIXED behaviour.
"""

from __future__ import annotations

from typing import Any

import pytest

from conftest import EDITOR_TOKEN, VIEWER_TOKEN, Admin


async def test_a6_valid_tokens_are_not_locked_out_by_failures(admin: Admin) -> None:
    for _ in range(10):
        assert (await admin.get("/admin/api/session", token="wrong")).status_code == 401
    assert (await admin.get("/admin/api/session", token="wrong")).status_code == 429
    ok = await admin.get("/admin/api/session", token=EDITOR_TOKEN)
    assert ok.status_code == 200 and ok.json()["role"] == "editor"
    assert (await admin.get("/admin/api/session", token=VIEWER_TOKEN)).status_code == 200
    assert (await admin.get("/admin/api/session", token="wrong")).status_code == 429


async def _current(admin: Admin) -> tuple[str, dict[str, Any]]:
    resp = await admin.get("/admin/api/config")
    return resp.headers["etag"].strip('"'), resp.json()["editable"]


async def _put(admin: Admin, edit: dict[str, Any], etag: str, **extra: Any) -> Any:
    return await admin.send("PUT", "/admin/api/config",
                            {"config": edit, "comment": "test", **extra},
                            **{"if-match": f'"{etag}"'})


async def test_a4_downgrade_needs_confirmation_on_apply_and_rollback(admin: Admin) -> None:
    base, _ = await _current(admin)
    hardened = await _put(admin, {"authorization": {"require_dpop": True}}, base)
    assert hardened.status_code == 200, hardened.text  # tightening needs no confirmation
    etag = hardened.json()["version_sha"]

    preview = await admin.send("POST", "/admin/api/config/validate",
                               {"config": {"authorization": {"require_dpop": False}}})
    assert "authorization.require_dpop turned off" in preview.json()["security_warnings"]

    body = {"sha": base, "comment": "oops"}
    refused = await admin.send("POST", "/admin/api/config/rollback", body,
                               **{"if-match": f'"{etag}"'})
    assert refused.status_code == 409
    data = refused.json()
    assert data["error"] == "agentgw_config_confirm_required"
    assert "authorization.require_dpop turned off" in data["security_warnings"]
    assert (await _current(admin))[0] == etag  # nothing changed

    bad = await admin.send("POST", "/admin/api/config/rollback",
                           {**body, "confirm_security_downgrade": "yes"},
                           **{"if-match": f'"{etag}"'})
    assert bad.status_code == 400

    done = await admin.send("POST", "/admin/api/config/rollback",
                            {**body, "confirm_security_downgrade": True},
                            **{"if-match": f'"{etag}"'})
    assert done.status_code == 200, done.text
    audit = (await admin.get("/admin/api/audit")).json()["items"]
    assert audit[0]["action"] == "rollback"
    assert "authorization.require_dpop turned off" in audit[0]["security_ack"]
    assert audit[1]["security_ack"] == []
    assert (await admin.get("/admin/api/audit/verify")).json()["ok"] is True


async def test_a8_receipt_jws_only_for_editors(admin: Admin,
                                               monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[bool] = []

    async def fake_receipt(rid: str, *, include_jws: bool = False) -> dict[str, Any]:
        calls.append(include_jws)
        return {"id": rid, "claims": {"user_hash": "0" * 32},
                "jws": "a.b.c" if include_jws else None}

    monkeypatch.setattr(admin.ctx.queries, "receipt", fake_receipt)
    viewer = await admin.get("/admin/api/receipts/r-1", token=VIEWER_TOKEN)
    editor = await admin.get("/admin/api/receipts/r-1", token=EDITOR_TOKEN)
    assert viewer.status_code == editor.status_code == 200
    assert viewer.json()["jws"] is None and editor.json()["jws"] == "a.b.c"
    assert calls == [False, True]
