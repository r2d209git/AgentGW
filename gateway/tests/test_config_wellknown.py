"""Config loading/validation and discovery endpoints."""

from __future__ import annotations

from collections.abc import Callable
from pathlib import Path
from typing import Any

import pydantic
import pytest
import yaml

from aci_gateway import errors
from aci_gateway.config import GatewayConfig, load_config
from conftest import Env, Keys, base_config


def _write_yaml(tmp_path: Path, keys: Keys) -> Path:
    raw = base_config(tmp_path, keys)
    raw.pop("base_dir")
    path = tmp_path / "gateway.yaml"
    path.write_text(yaml.safe_dump(raw, allow_unicode=True), encoding="utf-8")
    return path


def test_load_config_from_path_and_env(
    tmp_path: Path, keys: Keys, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = _write_yaml(tmp_path, keys)
    cfg = load_config(path)
    assert cfg.base_dir == str(tmp_path.resolve())
    assert cfg.resource == "https://api.example.co.kr/mcp"
    assert cfg.resolve_path("as.jwks.json") == tmp_path.resolve() / "as.jwks.json"
    assert cfg.resolve_path("/abs/x") == Path("/abs/x")
    assert cfg.tools["reservation.cancel"].rest is not None
    monkeypatch.setenv("ACI_GATEWAY_CONFIG", str(path))
    assert load_config().service.name == "예시레스토랑"


def test_load_config_errors(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("ACI_GATEWAY_CONFIG", raising=False)
    with pytest.raises(ValueError, match="not set"):
        load_config()
    bad = tmp_path / "bad.yaml"
    bad.write_text("- a\n- b\n")
    with pytest.raises(ValueError, match="mapping"):
        load_config(bad)


@pytest.mark.parametrize(
    "mutate",
    [
        lambda c: c["tools"]["reservation.search"].update(scope="aci:unknown"),
        lambda c: c["tools"]["reservation.search"].pop("rest"),
        lambda c: c["authorization"].update(jwks_uri="https://x/jwks"),
        lambda c: c["authorization"].pop("jwks_file"),
        lambda c: c["tools"]["reservation.search"]["rest"].update(method="TRACE"),
        lambda c: c["upstream"].update(type="grpc"),
        lambda c: c.update(unexpected=1),
        lambda c: c["receipts"].update(retention_days=0),
    ],
)
def test_config_validation(
    tmp_path: Path, keys: Keys, mutate: Callable[[dict[str, Any]], None]
) -> None:
    raw = base_config(tmp_path, keys)
    mutate(raw)
    with pytest.raises(pydantic.ValidationError):
        GatewayConfig.model_validate(raw)


def test_mcp_mode_does_not_need_rest_binding(tmp_path: Path, keys: Keys) -> None:
    raw = base_config(tmp_path, keys)
    raw["upstream"] = {"type": "mcp", "url": "http://mcp.test/mcp"}
    raw["tools"]["reservation.search"].pop("rest")
    cfg = GatewayConfig.model_validate(raw)
    assert cfg.upstream.type == "mcp"
    assert cfg.tools["reservation.search"].rest is None


async def test_manifest(env: Env) -> None:
    doc = (await env.client.get("/.well-known/aci.json")).json()
    assert doc["aci_version"] == "0.2"
    assert doc["service"] == {"name": "예시레스토랑", "operator": "example.co.kr"}
    assert doc["mcp"] == {"endpoint": "https://api.example.co.kr/mcp",
                          "transport": "streamable-http"}
    assert doc["identity"]["registered_agents_only"] is True
    assert doc["authorization"]["resource_metadata"].endswith("/oauth-protected-resource")
    assert doc["authorization"]["scopes"]["aci:purchase"] == {
        "risk": "high", "consent": "per-transaction", "step_up": "ciba"}
    assert doc["accounting"] == {
        "metering": {"unit": "tool_call", "price_krw": {"aci:read": 0, "aci:purchase": 50}},
        "payment_adapters": [],
    }
    assert doc["receipts"] == {
        "format": "jws", "alg": "EdDSA",
        "jwks_uri": "https://api.example.co.kr/.well-known/aci-receipt-keys.json",
        "retention_days": 1825,
    }
    assert doc["limits"] == {"rpm_per_agent": 600, "rpm_per_user": 30}
    assert doc["terms"] == "https://example.co.kr/aci-terms"


async def test_protected_resource_metadata(env: Env) -> None:
    for path in ("/.well-known/oauth-protected-resource",
                 "/.well-known/oauth-protected-resource/mcp"):
        doc = (await env.client.get(path)).json()
        assert doc["resource"] == "https://api.example.co.kr/mcp"
        assert doc["authorization_servers"] == ["https://auth.example.co.kr"]
        assert doc["scopes_supported"] == ["aci:read", "aci:purchase", "aci:cancel"]
        assert doc["bearer_methods_supported"] == ["header"]
        assert doc["resource_name"] == "예시레스토랑"


async def test_receipt_keys_are_public(env: Env) -> None:
    doc = (await env.client.get("/.well-known/aci-receipt-keys.json")).json()
    assert len(doc["keys"]) == 1
    key = doc["keys"][0]
    assert key["kty"] == "OKP" and key["kid"] == "rcpt-1"
    assert "d" not in key


async def test_health_and_get_mcp(env: Env) -> None:
    assert (await env.client.get("/healthz")).json() == {"status": "ok"}
    resp = await env.client.get("/mcp")
    assert resp.status_code == 405
    assert resp.headers["allow"] == "POST"


def test_rate_limited_retry_after_is_bounded() -> None:
    assert errors.rate_limited(float("inf"), "user").headers["Retry-After"] == "3600"
    assert errors.rate_limited(float("nan"), "user").headers["Retry-After"] == "1"
    assert errors.rate_limited(0.2, "user").headers["Retry-After"] == "1"
    assert errors.rate_limited(2.5, "user").headers["Retry-After"] == "3"
