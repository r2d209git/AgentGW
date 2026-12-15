"""Phase 4 packaging rule: core installs and runs with no console plugin.

`test_core_suite_passes_without_agentgw_admin` re-runs the whole core suite in a subprocess where
`agentgw_admin` cannot be imported and the `agentgw.plugins` entry-point group is empty — the
same situation as `pip install agentgw` without `agentgw-admin`.
"""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

from agentgw.app import create_app
from agentgw.config import GatewayConfig
from agentgw.plugin import PluginError

from conftest import Env, Keys, base_config

TESTS_DIR = Path(__file__).parent
NESTED_ENV = "AGENTGW_CORE_ONLY_RUN"
_BLOCKER = """
import importlib.abc, importlib.metadata as md, sys

class _NoAdmin(importlib.abc.MetaPathFinder):
    def find_spec(self, name, path=None, target=None):
        if name == "agentgw_admin" or name.startswith("agentgw_admin."):
            raise ModuleNotFoundError(f"No module named {name!r} (blocked)", name=name)
        return None

sys.meta_path.insert(0, _NoAdmin())
_orig = md.entry_points

def _entry_points(**kw):
    eps = _orig(**kw)
    if kw.get("group") == "agentgw.plugins":
        return md.EntryPoints(())
    return eps

md.entry_points = _entry_points
import pytest
sys.exit(pytest.main(sys.argv[1:]))
"""


async def test_core_app_does_not_import_the_plugin(env: Env) -> None:
    resp = await env.client.get("/healthz")
    assert resp.status_code == 200
    assert env.app.state.plugins.plugins == []
    paths = {getattr(r, "path", "") for r in env.app.routes}
    assert not any(p.startswith("/admin") or p == "/metrics" for p in paths)


def test_named_plugin_not_installed_fails_startup(tmp_path: Path, keys: Keys,
                                                  monkeypatch: pytest.MonkeyPatch) -> None:
    import agentgw.plugin as plugin_mod

    monkeypatch.setattr(plugin_mod, "_entry_points", dict)
    raw: dict[str, Any] = base_config(tmp_path, keys)
    raw["plugins"] = {"admin": {"bind": "127.0.0.1:9101"}}
    with pytest.raises(PluginError, match="not installed"):
        create_app(GatewayConfig.model_validate(raw))


@pytest.mark.skipif(bool(os.environ.get(NESTED_ENV)), reason="already the core-only run")
def test_core_suite_passes_without_agentgw_admin(tmp_path: Path) -> None:
    env = {k: v for k, v in os.environ.items() if not k.startswith("COV_CORE")}
    env[NESTED_ENV] = "1"
    proc = subprocess.run(
        [sys.executable, "-c", _BLOCKER, str(TESTS_DIR), "-q", "-x", "-p", "no:cacheprovider",
         "-p", "no:cov", "--basetemp", str(tmp_path / "nested")],
        cwd=TESTS_DIR.parent, env=env, capture_output=True, text=True, timeout=600,
    )
    tail = proc.stdout[-2000:] + proc.stderr[-2000:]
    assert proc.returncode == 0, tail
    assert "agentgw_admin" not in proc.stdout.replace("agentgw_admin (blocked)", "")
    assert " passed" in proc.stdout.splitlines()[-1], tail
