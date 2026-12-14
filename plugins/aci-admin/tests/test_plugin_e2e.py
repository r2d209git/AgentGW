"""The installed plugin, named under `plugins:`, starts its own listener with the gateway."""

from __future__ import annotations

import socket
from pathlib import Path

import httpx
import pytest
from aci_gateway.app import create_app
from aci_gateway.config import load_config
from aci_gateway.plugin import PluginError, load_plugins

import aci_admin

from conftest import EDITOR_TOKEN, admin_block, gateway_raw, write_config


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def test_entry_point_resolves_to_the_plugin(tmp_path: Path) -> None:
    raw = {**gateway_raw(tmp_path), "plugins": {"admin": admin_block()}}
    host = load_plugins(load_config(write_config(tmp_path, raw)))
    assert host.plugins == [aci_admin.plugin]


def test_bad_admin_block_fails_startup(tmp_path: Path) -> None:
    raw = {**gateway_raw(tmp_path), "plugins": {"admin": {"bind": "127.0.0.1:9101"}}}
    with pytest.raises(PluginError, match="plugins.admin"):
        create_app(load_config(write_config(tmp_path, raw)))


async def test_admin_listener_runs_with_the_gateway(tmp_path: Path) -> None:
    port = _free_port()
    raw = {**gateway_raw(tmp_path),
           "plugins": {"admin": admin_block(bind=f"127.0.0.1:{port}")}}
    app = create_app(load_config(write_config(tmp_path, raw)))
    base = f"http://127.0.0.1:{port}"
    async with app.router.lifespan_context(app):
        async with httpx.AsyncClient(base_url=base) as client:
            resp = await client.get("/admin/api/session",
                                    headers={"authorization": f"Bearer {EDITOR_TOKEN}"})
            assert resp.json() == {"name": "platform", "role": "editor"}
            assert "content-security-policy" in resp.headers
            assert (await client.get("/admin/")).status_code == 200
        public = {getattr(r, "path", "") for r in app.routes}
        assert not any(p.startswith("/admin") for p in public)  # never on the MCP listener
    with pytest.raises(httpx.ConnectError):
        async with httpx.AsyncClient(base_url=base) as client:
            await client.get("/admin/")
