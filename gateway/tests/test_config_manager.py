"""Phase 4: ConfigManager — validate / diff / atomic write / hot swap / history / audit."""

from __future__ import annotations

import os
import sqlite3
from pathlib import Path
from typing import Any

import pytest
import yaml

from aci_gateway import app as app_module
from aci_gateway.config import GatewayConfig
from aci_gateway.config_edit import REDACTED, merge_edit, redact
from aci_gateway.config_history import ConfigHistory, atomic_write
from aci_gateway.config_manager import (
    ConfigError,
    ConfigManager,
    InvalidConfig,
    ReadOnlyConfig,
    StaleConfig,
    UnknownVersion,
)

from conftest import Env, MakeEnv

NEW_TOOL = {"scope": "aci:read", "description": "Menu",
            "input_schema": {"type": "object", "properties": {}},
            "rest": {"method": "GET", "path": "/menu"}}


def _mgr(env: Env) -> ConfigManager:
    manager: ConfigManager = env.app.state.config_manager
    return manager


def _with_tool(manager: ConfigManager, name: str = "menu.list") -> dict[str, Any]:
    tools = manager.editable()["tools"]
    return {"tools": {**tools, name: NEW_TOOL}}


async def _tool_names(env: Env) -> list[str]:
    resp = await env.rpc("tools/list")
    return [t["name"] for t in resp.json()["result"]["tools"]]


@pytest.fixture
def fenv(make_env: MakeEnv) -> Env:
    return make_env(from_file=True)


def test_validate_reports_diff_and_warnings(fenv: Env) -> None:
    manager = _mgr(fenv)
    tools = manager.editable()["tools"]
    del tools["reservation.cancel"]
    result = manager.validate({"tools": {**tools, "menu.list": NEW_TOOL}})
    assert result.ok and result.errors == []
    assert "+  menu.list:" in result.diff and "-  reservation.cancel:" in result.diff
    assert result.warnings == ["tool 'reservation.cancel' will be removed"]


@pytest.mark.parametrize(("edit", "path"), [
    ({"upstream": {"type": "rest", "base_url": "http://evil"}}, "upstream"),
    ({"tools": {"x": {**NEW_TOOL, "scope": "nope"}}}, ""),
    ({"limits": {"rpm_per_user": 0}}, "limits.rpm_per_user"),
    ({"agents": {"allowed_directories": ["http://agent.example/d"]}},
     "agents.allowed_directories.0"),
    ({"plugins": {"admin": {}}}, "plugins"),
])
def test_validate_rejects(fenv: Env, edit: dict[str, Any], path: str) -> None:
    result = _mgr(fenv).validate(edit)
    assert not result.ok
    assert result.errors[0]["path"] == path
    assert result.config is None


def test_validate_rejects_non_object_and_unconfigured_ciba(make_env: MakeEnv) -> None:
    def no_ciba(raw: dict[str, Any]) -> None:
        del raw["authorization"]["ciba"]
        raw["authorization"]["scopes"]["aci:purchase"].pop("step_up")

    manager = _mgr(make_env(no_ciba, from_file=True))
    assert not manager.validate([1]).ok
    result = manager.validate({"authorization": {"ciba": {"max_per_minute": 3}}})
    assert not result.ok and "restart-only" in result.errors[0]["message"]


async def test_apply_hot_reloads_and_audits(fenv: Env) -> None:
    manager = _mgr(fenv)
    before = manager.current()
    assert "menu.list" not in await _tool_names(fenv)
    edit = {**_with_tool(manager), "limits": {**manager.editable()["limits"], "rpm_per_user": 31}}
    snap = await manager.apply(edit, author="platform", comment="add menu",
                               if_match=f'"{before.version_sha}"')
    assert snap.version_sha != before.version_sha
    assert "menu.list" in await _tool_names(fenv)  # derived objects rebuilt
    manifest = (await fenv.client.get("/.well-known/aci.json")).json()
    assert manifest["limits"]["rpm_per_user"] == 31
    on_disk = yaml.safe_load(Path(before.source_path or "").read_text())
    assert "menu.list" in on_disk["tools"] and "base_dir" not in on_disk
    history = manager.history()
    assert [h["sha"] for h in history] == [snap.version_sha, before.version_sha]
    assert history[0]["author"] == "platform" and history[1]["author"] == "system"
    rows = manager.audit()["items"]
    assert rows[0]["action"] == "apply" and rows[0]["before_sha"] == before.version_sha
    verdict = manager.verify_audit()
    assert verdict["ok"] is True and verdict["checked"] == 1 and verdict["first_bad"] is None
    assert verdict["head"] == manager.audit_head() and verdict["head"]["id"] == 1


async def test_apply_requires_current_version(fenv: Env) -> None:
    manager = _mgr(fenv)
    for if_match in (None, "stale"):
        with pytest.raises(StaleConfig):
            await manager.apply(_with_tool(manager), author="a", comment="c", if_match=if_match)
    assert manager.history() == []


async def test_invalid_or_failed_build_leaves_config_untouched(
    fenv: Env, monkeypatch: pytest.MonkeyPatch
) -> None:
    manager = _mgr(fenv)
    snap = manager.current()
    source = Path(snap.source_path or "")
    text = source.read_text()
    with pytest.raises(InvalidConfig) as err:
        await manager.apply({"limits": {"rpm_per_user": -1}}, author="a", comment="c",
                            if_match=snap.version_sha)
    assert err.value.result.errors
    monkeypatch.setattr(app_module, "_build_live", _boom)
    with pytest.raises(RuntimeError):
        await manager.apply(_with_tool(manager), author="a", comment="c",
                            if_match=snap.version_sha)
    assert manager.current() is snap and source.read_text() == text
    monkeypatch.undo()
    assert "menu.list" not in await _tool_names(fenv)


def _boom(*_a: Any) -> Any:
    raise RuntimeError("derived objects failed")


async def test_noop_apply_keeps_version(fenv: Env) -> None:
    manager = _mgr(fenv)
    snap = manager.current()
    same = await manager.apply({}, author="a", comment="c", if_match=snap.version_sha)
    assert same is snap and manager.history() == []


async def test_rollback_restores_editable_sections(fenv: Env) -> None:
    manager = _mgr(fenv)
    first = manager.current().version_sha
    added = await manager.apply(_with_tool(manager), author="a", comment="add",
                                if_match=first)
    back = await manager.rollback(first, author="b", comment="undo",
                                  if_match=added.version_sha)
    assert "menu.list" not in await _tool_names(fenv)
    assert manager.audit()["items"][0]["action"] == "rollback"
    with pytest.raises(UnknownVersion):
        await manager.rollback("0" * 64, author="b", comment="x", if_match=back.version_sha)
    with pytest.raises(UnknownVersion):
        manager.history_version("../../etc/passwd")
    assert "tools" in manager.history_version(first)


async def test_rollback_of_corrupted_version_fails(fenv: Env) -> None:
    manager = _mgr(fenv)
    first = manager.current().version_sha
    added = await manager.apply(_with_tool(manager), author="a", comment="add", if_match=first)
    hist_dir = fenv.app.state.config.resolve_path("var/config-history")
    (hist_dir / f"{first}.yaml").write_text("tools: [broken\n")
    with pytest.raises(ConfigError):
        await manager.rollback(first, author="b", comment="x", if_match=added.version_sha)


async def test_config_without_source_file_is_read_only(env: Env) -> None:
    manager = _mgr(env)
    assert not manager.writable
    with pytest.raises(ReadOnlyConfig):
        await manager.apply({}, author="a", comment="c",
                            if_match=manager.current().version_sha)
    assert manager.validate(_with_tool(manager)).ok  # validation still works


async def test_audit_chain_detects_tampering(fenv: Env) -> None:
    manager = _mgr(fenv)
    sha = manager.current().version_sha
    snap = await manager.apply(_with_tool(manager), author="a", comment="1", if_match=sha)
    await manager.apply(_with_tool(manager, "menu.other"), author="a", comment="2",
                        if_match=snap.version_sha)
    db = fenv.app.state.config.resolve_path("var/config-history/audit.db")
    con = sqlite3.connect(db)
    con.execute("UPDATE config_audit SET author='mallory' WHERE id=1")
    con.commit()
    con.close()
    assert manager.verify_audit()["first_bad"] == {"id": 1, "reason": "hash mismatch"}
    page = manager.audit(limit=1)
    assert page["next_cursor"] == 2 and manager.audit(cursor=2)["items"][0]["id"] == 1


async def test_observer_notified_and_failures_contained(fenv: Env) -> None:
    calls: list[tuple[str, Any]] = []

    class Obs:
        def on_config(self, cfg: GatewayConfig, sha: str) -> None:
            calls.append(("on_config", sha))

        def config_change(self, **kw: Any) -> None:
            calls.append(("config_change", kw["action"]))

    manager = _mgr(fenv)
    manager.set_observer(Obs())
    snap = await manager.apply(_with_tool(manager), author="a", comment="c",
                               if_match=manager.current().version_sha)
    assert calls[-2:] == [("on_config", snap.version_sha), ("config_change", "apply")]

    class Broken:
        def on_config(self, *_a: Any) -> None:
            raise RuntimeError("x")

        def config_change(self, **_kw: Any) -> None:
            raise RuntimeError("x")

    manager.set_observer(Broken())
    await manager.apply(_with_tool(manager, "menu.other"), author="a", comment="c",
                        if_match=snap.version_sha)  # never raises


def test_history_prunes_to_keep(tmp_path: Path) -> None:
    hist = ConfigHistory(tmp_path, keep=2)
    for i, sha in enumerate(("a" * 64, "b" * 64, "c" * 64)):
        hist.record(sha, b"x: 1\n", ts=float(i), author="t", comment=str(i))
    assert [e["sha"] for e in hist.entries()] == ["c" * 64, "b" * 64]
    assert not (tmp_path / f"{'a' * 64}.yaml").exists() and hist.has("b" * 64)
    with pytest.raises(KeyError):
        hist.read("a" * 64)


def test_atomic_write_keeps_mode(tmp_path: Path) -> None:
    target = tmp_path / "gateway.yaml"
    target.write_text("old")
    os.chmod(target, 0o640)
    atomic_write(target, b"new")
    assert target.read_text() == "new" and (target.stat().st_mode & 0o777) == 0o640
    assert [p.name for p in tmp_path.iterdir()] == ["gateway.yaml"]


def test_redaction_and_merge_semantics() -> None:
    doc = {"state": {"redis_url": "redis://u:p@h/0"}, "plugins": {"admin": {"tokens": [
        {"name": "x", "sha256": "ab"}]}}, "ciba": {"client_secret_env": "S"}, "n": None}
    out = redact(doc)
    assert out["state"]["redis_url"] == REDACTED and out["plugins"]["admin"]["tokens"] == [
        REDACTED]
    assert out["ciba"]["client_secret_env"] == REDACTED and out["n"] is None
    raw = {"authorization": {"ciba": {"endpoint": "e", "timeout_s": 5}}, "tools": {"a": 1}}
    merged = merge_edit(raw, {"authorization": {"require_dpop": True, "ciba": {
        "timeout_s": None, "max_per_minute": 2}}, "scopes": {"s": {"risk": "low"}}})
    assert merged["authorization"]["ciba"] == {"endpoint": "e", "max_per_minute": 2}
    assert merged["authorization"]["require_dpop"] is True
    assert merged["authorization"]["scopes"] == {"s": {"risk": "low"}}
    assert raw["authorization"]["ciba"]["timeout_s"] == 5  # input not mutated


def test_redacted_config_and_schema(fenv: Env) -> None:
    manager = _mgr(fenv)
    full = manager.redacted_config()
    assert "base_dir" not in full and "source_path" not in full
    assert set(manager.schema()["properties"]) == set(manager.editable_sections)
