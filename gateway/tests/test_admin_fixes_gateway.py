"""Regression tests for the admin-console security review (gateway side: A1 A3 A4 A5 A7 A9).

Ported from secreview's PoCs (secreview-tmp/p4/test_admin_core.py); each asserts the FIXED
behaviour: the attack input is rejected or the tampering is detected.
"""

from __future__ import annotations

import dataclasses
import json
import sqlite3
from typing import Any

import httpx
import pytest
from pydantic import ValidationError

from aci_gateway.app import LiveGateway
from aci_gateway.config import GatewayConfig, RestBinding, RestUpstream, ToolConfig
from aci_gateway.config_edit import redact, redact_url, security_warnings
from aci_gateway.config_history import GENESIS_HASH, _row_hash
from aci_gateway.config_manager import ConfigManager, ConfirmRequired
from aci_gateway.errors import AciError
from aci_gateway.rest_path import UnsafeUpstreamUrl, check_rest_path, join_upstream_url
from aci_gateway.upstream.rest import RestUpstreamClient

from conftest import UPSTREAM, Env, MakeEnv

TOOL = {"scope": "aci:read", "description": "Menu",
        "input_schema": {"type": "object", "properties": {}},
        "rest": {"method": "GET", "path": "/menu"}}
POC_PATHS = ["@evil.example/steal", ".evil.example/steal", ":6379/x"]


@pytest.fixture
def fenv(make_env: MakeEnv) -> Env:
    return make_env(from_file=True)


def mgr(env: Env) -> ConfigManager:
    return env.app.state.config_manager


def _with_tool(m: ConfigManager, path: str) -> dict[str, Any]:
    return {"tools": {**m.editable()["tools"],
                      "menu.list": {**TOOL, "rest": {"method": "GET", "path": path}}}}


# --- A1: rest.path cannot change the upstream origin --------------------------------------

@pytest.mark.parametrize("path", POC_PATHS)
async def test_a1_poc_paths_are_rejected_by_validate_and_apply(fenv: Env, path: str) -> None:
    m = mgr(fenv)
    before = m.current().version_sha
    res = m.validate(_with_tool(m, path))
    assert not res.ok and any("rest.path" in e["message"] for e in res.errors)
    with pytest.raises(Exception, match="invalid"):
        await m.apply(_with_tool(m, path), author="ed", comment="x", if_match=before)
    assert m.current().version_sha == before
    assert fenv.upstream_requests == []


@pytest.mark.parametrize("path", [
    "menu", "//evil.example/x", "/a\\b", "/a#b", "/a?x=1", "/a b", "/a\x00b", "/a/../b",
    "/a/%2e%2e/b", "/a/%2Fevil", "/x{id}", "/{id}x", "/{a b}", "/a/@b", "http://evil/x",
])
def test_a1_unsafe_paths_rejected_at_load(path: str) -> None:
    with pytest.raises(ValidationError):
        RestBinding(method="GET", path=path)


@pytest.mark.parametrize("path", ["/", "/menu", "/reservations/{reservation_id}",
                                  "/v1/a-b_c.d~e/{x}/f:g"])
def test_a1_plain_paths_accepted(path: str) -> None:
    check_rest_path(path)


def test_a1_join_keeps_origin_and_base_path() -> None:
    base = httpx.URL("https://api.example:8443/v1/")
    joined = join_upstream_url(base, "/items/a%2Fb")
    assert str(joined) == "https://api.example:8443/v1/items/a%2Fb"
    for bad in ["@evil.example/x", "//evil.example/x", "/a@b", ".evil/x"]:
        with pytest.raises(UnsafeUpstreamUrl):
            join_upstream_url(base, bad)


class _Ctx:
    def identity_headers(self) -> dict[str, str]:
        return {}


def _recording_client(sent: list[httpx.Request]) -> httpx.AsyncClient:
    def handler(request: httpx.Request) -> httpx.Response:
        sent.append(request)
        return httpx.Response(200, json={})

    return httpx.AsyncClient(transport=httpx.MockTransport(handler))


async def test_a1_runtime_check_refuses_unvalidated_binding() -> None:
    """Defense in depth: even a binding that skipped validation sends nothing off-origin."""
    sent: list[httpx.Request] = []
    client = _recording_client(sent)
    up = RestUpstreamClient(RestUpstream(type="rest", base_url=UPSTREAM), client, ())
    tool = ToolConfig.model_construct(
        scope="aci:read", rest=RestBinding.model_construct(method="GET", path="@evil.example/x"))
    with pytest.raises(AciError) as info:
        await up.call_tool(tool, {}, _Ctx())  # type: ignore[arg-type]
    assert info.value.code == "aci_upstream_error" and sent == []
    await client.aclose()


async def test_a1_path_params_are_single_encoded_segments() -> None:
    sent: list[httpx.Request] = []
    client = _recording_client(sent)
    up = RestUpstreamClient(RestUpstream(type="rest", base_url=UPSTREAM + "/api"), client, ())
    tool = ToolConfig(scope="aci:cancel",
                      rest=RestBinding(method="DELETE", path="/reservations/{rid}"))
    await up.call_tool(tool, {"rid": "../../admin@x/y"}, _Ctx())  # type: ignore[arg-type]
    assert sent[-1].url.host == "upstream.test" and sent[-1].url.port is None
    assert sent[-1].url.raw_path == b"/api/reservations/..%2F..%2Fadmin%40x%2Fy"
    await client.aclose()


# --- A3: signed audit rows + exported head -------------------------------------------------

async def _two_changes(m: ConfigManager) -> None:
    s1 = await m.apply({"tools": {**m.editable()["tools"], "a": TOOL}}, author="mallory",
                       comment="1", if_match=m.current().version_sha)
    await m.apply({"tools": {**m.editable()["tools"], "b": TOOL}}, author="mallory",
                  comment="2", if_match=s1.version_sha)


def _audit_db(env: Env) -> sqlite3.Connection:
    return sqlite3.connect(env.app.state.config.resolve_path("var/config-history/audit.db"))


async def test_a3_rewritten_chain_fails_signature_check(fenv: Env) -> None:
    m = mgr(fenv)
    await _two_changes(m)
    assert m.verify_audit()["ok"] is True
    con = _audit_db(fenv)
    cols = [c[1] for c in con.execute("PRAGMA table_info(config_audit)")]
    rows = [dict(zip(cols, r)) for r in con.execute("SELECT * FROM config_audit ORDER BY id")]
    prev = GENESIS_HASH
    for row in rows:  # secreview PoC: rewrite authors and re-chain without the key
        row["author"], row["prev_hash"] = "alice", prev
        row["hash"] = prev = _row_hash(row)
        con.execute("UPDATE config_audit SET author=?, prev_hash=?, hash=? WHERE id=?",
                    (row["author"], row["prev_hash"], row["hash"], row["id"]))
    con.commit()
    con.close()
    verdict = m.verify_audit()
    assert verdict["ok"] is False and verdict["first_bad"]["reason"] == "signature invalid"


async def test_a3_tail_delete_is_detected(fenv: Env) -> None:
    m = mgr(fenv)
    await _two_changes(m)
    external = m.verify_audit()["head"]  # e.g. from the config_change event / metric
    con = _audit_db(fenv)
    con.execute("DELETE FROM config_audit WHERE id=(SELECT max(id) FROM config_audit)")
    con.commit()
    con.close()
    assert "chain head mismatch" in m.verify_audit()["first_bad"]["reason"]
    head_file = fenv.app.state.config.resolve_path("var/config-history/audit-head.json")
    head_file.unlink()  # attacker also removes the local head: the external copy still wins
    assert m.verify_audit()["ok"] is True
    verdict = m.verify_audit(expected_head=external)
    assert verdict["ok"] is False and "chain head mismatch" in verdict["first_bad"]["reason"]


async def test_a3_rows_carry_jws_and_head_reaches_observer(fenv: Env) -> None:
    m = mgr(fenv)
    seen: list[dict[str, Any]] = []

    class Observer:
        def on_config(self, _snap: Any) -> None: ...

        def config_change(self, **kw: Any) -> None:
            seen.append(kw)

    m.set_observer(Observer())
    await _two_changes(m)
    item = m.audit()["items"][0]
    assert item["sig"].count(".") == 2
    assert seen[-1]["audit_head"] == m.audit_head() == {"id": item["id"], "hash": item["hash"]}


# --- A4: security downgrades need explicit confirmation ------------------------------------

async def test_a4_rollback_downgrade_requires_confirmation(fenv: Env) -> None:
    m = mgr(fenv)
    base = m.current().version_sha
    s1 = await m.apply({"authorization": {"require_dpop": True}}, author="ed", comment="harden",
                       if_match=base)
    with pytest.raises(ConfirmRequired) as info:
        await m.rollback(base, author="ed2", comment="oops", if_match=s1.version_sha)
    assert info.value.status == 409 and info.value.code == "aci_config_confirm_required"
    assert "authorization.require_dpop turned off" in info.value.security_warnings
    assert m.current().config.authorization.require_dpop is True
    snap = await m.rollback(base, author="ed2", comment="oops", if_match=s1.version_sha,
                            confirm_security_downgrade=True)
    assert snap.config.authorization.require_dpop is False
    assert m.audit()["items"][0]["security_ack"] == info.value.security_warnings


def _cfg(env: Env, mutate: Any) -> GatewayConfig:
    raw = json.loads(env.app.state.config.model_dump_json(exclude={"source_path"}))
    mutate(raw)
    return GatewayConfig.model_validate(raw)


def test_a4_security_warning_catalogue(fenv: Env) -> None:
    old = _cfg(fenv, lambda raw: None)
    assert old.directory.require_signed_response is True  # the default

    def weaken(raw: dict[str, Any]) -> None:
        raw["agents"]["registered_only"] = False
        raw["directory"]["require_signed_response"] = False
        raw["agents"]["allowed_directories"].append("https://new-dir.example/keys")
        raw["authorization"]["scopes"]["aci:purchase"]["step_up"] = None
        tool = raw["tools"]["reservation.create"]
        tool.update(mutating=False, amount=None, approval_message="{service} 확인")
        raw["limits"]["rpm_per_user"] = 301
        raw["idempotency"]["max_keys_per_user"] *= 11
        raw["authorization"]["ciba"]["max_per_minute"] *= 11

    new = _cfg(fenv, weaken)
    text = "\n".join(security_warnings(old, new))
    for needle in ["directory.require_signed_response turned off",
                   "agents.registered_only turned off", "new allowed agent directory",
                   "loses step_up", "no longer mutating", "loses its amount",
                   "approval_message changed", "limits.rpm_per_user raised",
                   "idempotency.max_keys_per_user raised", "ciba.max_per_minute raised"]:
        assert needle in text
    assert security_warnings(new, old) == ["tool 'reservation.create' approval_message changed "
                                           "(shown on the user's device)"]


# --- A5: hot reload rebuilds the CIBA client ------------------------------------------------

def test_a5_ciba_client_follows_snapshot_and_inflight_keeps_old(fenv: Env) -> None:
    rt = dataclasses.replace(fenv.app.state.transactions.runtime, ciba_override=None)
    gateway = LiveGateway(rt, fenv.app.state.config)
    old_runner = gateway.current.transactions
    old_runner._tasks.add(object())  # simulate a detached transaction still running

    def shorter(raw: dict[str, Any]) -> None:
        raw["authorization"]["ciba"].update(timeout_s=10, poll_interval_s=1)

    gateway.prepare(_cfg(fenv, shorter))()
    new_runner = gateway.current.transactions
    assert new_runner is not old_runner and new_runner._ciba is not old_runner._ciba
    assert new_runner._ciba._cfg.timeout_s == 10 and new_runner._ciba._cfg.poll_interval_s == 1
    assert old_runner._ciba._cfg.timeout_s == fenv.app.state.config.authorization.ciba.timeout_s
    assert old_runner in gateway._runners  # in-flight work keeps its client until drained
    old_runner._tasks.clear()


# --- A7: URL credentials are redacted ---------------------------------------------------------

@pytest.mark.parametrize("url,expected", [
    ("https://user:pw@api.example/x?api_key=s&page=2",
     "https://***@api.example/x?api_key=***&page=2"),
    ("https://api.example:8443/x?Auth=1&sig=2&q=3",
     "https://api.example:8443/x?Auth=***&sig=***&q=3"),
    ("redis://:pw@cache:6379/0", "redis://***@cache:6379/0"),
    ("https://plain.example/a", "https://plain.example/a"),
    ("http://[::1]:9/x", "http://[::1]:9/x"),
    ("http://h:notaport/x", "***"),
])
def test_a7_redact_url(url: str, expected: str) -> None:
    assert redact_url(url) == expected


def test_a7_redacted_config_hides_url_userinfo(make_env: MakeEnv) -> None:
    def creds(raw: dict[str, Any]) -> None:
        raw["upstream"]["base_url"] = "http://svc:hunter2@upstream.test/?token=abc"

    env = make_env(creds, from_file=True)
    text = json.dumps(mgr(env).redacted_config())
    assert "hunter2" not in text and "abc" not in text and "upstream.test" in text
    assert redact({"nested": ["https://u:p@h/x"]}) == {"nested": ["https://***@h/x"]}


# --- A9: narrower editable surface --------------------------------------------------------------

def test_a9_service_operator_is_restart_only(fenv: Env) -> None:
    m = mgr(fenv)
    assert set(m.editable()["service"]) == {"name", "terms"}
    res = m.validate({"service": {"name": "x", "operator": "evil.example"}})
    assert not res.ok and any("operator" in e["path"] for e in res.errors)
    ok = m.validate({"service": {"name": "새 이름"}})
    assert ok.ok and ok.config is not None
    assert ok.config.service.operator == m.current().config.service.operator


def test_a9_approval_message_fields_must_exist(fenv: Env) -> None:
    m = mgr(fenv)
    tools = m.editable()["tools"]
    bad = {**tools, "reservation.create": {**tools["reservation.create"],
                                           "approval_message": "{service} {card_number} 결제"}}
    res = m.validate({"tools": bad})
    assert not res.ok and any("card_number" in e["message"] for e in res.errors)
    good = {**tools, "reservation.create": {**tools["reservation.create"],
                                            "approval_message": "{tool}: {deposit:,}원"}}
    res = m.validate({"tools": good})
    assert res.ok and any("approval_message changed" in w for w in res.security_warnings)


def _strip_sigs(env: Env, where: str) -> None:
    con = _audit_db(env)
    con.execute(f"UPDATE config_audit SET sig=NULL WHERE {where}")
    con.commit()
    con.close()


async def _three_changes(m: ConfigManager) -> None:
    await _two_changes(m)
    await m.apply({"tools": {**m.editable()["tools"], "c": TOOL}}, author="ed", comment="3",
                  if_match=m.current().version_sha)


async def test_a3_leading_unsigned_rows_are_legacy(fenv: Env) -> None:
    m = mgr(fenv)
    await _three_changes(m)  # audit rows 1..3
    _strip_sigs(fenv, "id <= 2")  # as written before audit signing existed
    verdict = m.verify_audit()
    assert verdict["ok"] is True and verdict["legacy_unsigned"] == 2
    assert verdict["checked"] == 3 and verdict["head"]["id"] == 3
    assert "2 legacy unsigned" in verdict["warnings"][0]


async def test_a3_unsigned_row_after_signed_fails(fenv: Env) -> None:
    m = mgr(fenv)
    await _three_changes(m)
    _strip_sigs(fenv, "id = 2")
    verdict = m.verify_audit()
    assert verdict["ok"] is False and verdict["checked"] == 1
    assert verdict["first_bad"] == {"id": 2, "reason": "unsigned row after signed rows"}
    assert verdict["head"]["id"] == 3  # head always filled


async def test_a3_fully_stripped_chain_is_flagged_and_caught_by_external_head(fenv: Env) -> None:
    m = mgr(fenv)
    await _three_changes(m)
    external = m.audit_head()
    _strip_sigs(fenv, "1 = 1")  # every row now looks legacy: visible as a warning
    verdict = m.verify_audit()
    assert verdict["ok"] is True and verdict["legacy_unsigned"] == 3 and verdict["warnings"]
    con = _audit_db(fenv)  # ...and a rewrite of the stripped chain breaks the external head
    cols = [c[1] for c in con.execute("PRAGMA table_info(config_audit)")]
    rows = [dict(zip(cols, r)) for r in con.execute("SELECT * FROM config_audit ORDER BY id")]
    prev = GENESIS_HASH
    for row in rows:
        row["author"], row["prev_hash"] = "alice", prev
        row["hash"] = prev = _row_hash(row)
        con.execute("UPDATE config_audit SET author=?, prev_hash=?, hash=? WHERE id=?",
                    (row["author"], row["prev_hash"], row["hash"], row["id"]))
    con.commit()
    con.close()
    fenv.app.state.config.resolve_path("var/config-history/audit-head.json").unlink()
    assert "chain head mismatch" in m.verify_audit(expected_head=external)["first_bad"]["reason"]
