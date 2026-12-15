"""Admin plugin fixtures: a real gateway app (file-backed config) plus the admin ASGI app."""

from __future__ import annotations

import json
from collections.abc import AsyncIterator
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import agentgw_core
import httpx
import pytest
import yaml
from agentgw.app import create_app
from agentgw.config import load_config
from agentgw.plugin import PluginContext

from agentgw_admin.app import build_admin_app
from agentgw_admin.auth import token_digest
from agentgw_admin.config import AdminConfig

VIEWER_TOKEN = "viewer-token-0123456789"
EDITOR_TOKEN = "editor-token-0123456789"
ISSUER = "https://auth.example.co.kr"


def gateway_raw(tmp_path: Path) -> dict[str, Any]:
    as_key = agentgw_core.generate_ed25519_jwk("as-1")
    jwks = {"keys": [json.loads(agentgw_core.public_jwk(as_key))]}
    (tmp_path / "as.jwks.json").write_text(json.dumps(jwks))
    (tmp_path / "receipt.jwk.json").write_text(agentgw_core.generate_ed25519_jwk("rcpt-1"))
    return {
        "public_base_url": "https://api.example.co.kr",
        "service": {"name": "예시레스토랑", "operator": "example.co.kr"},
        "upstream": {"type": "rest", "base_url": "http://upstream.test"},
        "authorization": {
            "authorization_servers": [ISSUER], "issuer": ISSUER, "jwks_file": "as.jwks.json",
            "scopes": {"aci:read": {"risk": "low"}},
        },
        "agents": {"allowed_directories": ["https://agent.example/.well-known/d"]},
        "metering": {"db_path": "agentgw.db"},
        "receipts": {"signing_key_file": "receipt.jwk.json"},
        "tools": {"menu.list": {"scope": "aci:read", "rest": {"method": "GET", "path": "/m"}}},
    }


def admin_block(**extra: Any) -> dict[str, Any]:
    return {"bind": "127.0.0.1:9101", "tokens": [
        {"name": "ops-oncall", "role": "viewer", "sha256": token_digest(VIEWER_TOKEN)},
        {"name": "platform", "role": "editor", "sha256": token_digest(EDITOR_TOKEN)},
    ], **extra}


def write_config(tmp_path: Path, raw: dict[str, Any]) -> Path:
    path = tmp_path / "gateway.yaml"
    path.write_text(yaml.safe_dump(raw, allow_unicode=True, sort_keys=False))
    return path


@dataclass
class Admin:
    client: httpx.AsyncClient
    gateway: Any
    ctx: PluginContext

    async def get(self, path: str, token: str | None = VIEWER_TOKEN,
                  **params: Any) -> httpx.Response:
        return await self.client.get(path, headers=_auth(token, {}), params=params or None)

    async def send(self, method: str, path: str, body: Any, token: str | None = EDITOR_TOKEN,
                   **headers: str) -> httpx.Response:
        return await self.client.request(method, path, json=body,
                                         headers=_auth(token, headers))


def _auth(token: str | None, headers: dict[str, str]) -> dict[str, str]:
    return {**headers, "authorization": f"Bearer {token}"} if token else headers


@pytest.fixture
async def admin(tmp_path: Path) -> AsyncIterator[Admin]:
    cfg = load_config(write_config(tmp_path, gateway_raw(tmp_path)))
    gateway = create_app(cfg, http_client=httpx.AsyncClient(
        transport=httpx.MockTransport(lambda r: httpx.Response(200, json={}))))
    obs = gateway.state.observability
    ctx = PluginContext(config_manager=gateway.state.config_manager,
                        metrics=obs.metrics.registry, events=obs.events, queries=obs.queries,
                        build_info={"version": "test"}, _host=gateway.state.plugins)
    static = tmp_path / "static"
    (static / "assets").mkdir(parents=True)
    (static / "index.html").write_text("<!doctype html><title>console</title>")
    (static / "assets" / "app-1234.js").write_text("console.log(1)")
    app = build_admin_app(ctx, AdminConfig.model_validate(admin_block()), static_dir=static)
    transport = httpx.ASGITransport(app=app, client=("10.0.0.5", 5000))
    async with httpx.AsyncClient(transport=transport, base_url="http://admin.test") as client:
        yield Admin(client, gateway, ctx)
