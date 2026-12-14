"""P11: memory state backend must refuse to start with more than one worker."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest
import yaml

import aci_gateway.__main__ as cli
from aci_gateway.config import GatewayConfig
from aci_gateway.state import check_worker_safety
from aci_gateway.state.workers import configured_workers
from conftest import Keys, base_config


def _cfg(tmp_path: Path, keys: Keys, **sections: dict[str, Any]) -> GatewayConfig:
    raw = base_config(tmp_path, keys)
    for name, values in sections.items():
        raw.setdefault(name, {}).update(values)
    return GatewayConfig.model_validate(raw)


def test_configured_workers() -> None:
    assert configured_workers(3, {}) == 3
    assert configured_workers(None, {}) == 1
    assert configured_workers(None, {"WEB_CONCURRENCY": " 4 "}) == 4
    with pytest.raises(ValueError, match="WEB_CONCURRENCY"):
        configured_workers(None, {"WEB_CONCURRENCY": "many"})


def test_memory_multiworker_refused(tmp_path: Path, keys: Keys) -> None:
    cfg = _cfg(tmp_path, keys)
    check_worker_safety(cfg, 1, {})
    check_worker_safety(cfg, None, {})
    with pytest.raises(ValueError, match="cannot be used with 4 workers"):
        check_worker_safety(cfg, 4, {})
    with pytest.raises(ValueError, match="2 workers"):
        check_worker_safety(cfg, None, {"WEB_CONCURRENCY": "2"})


def test_redis_or_dev_override_allows_multiworker(tmp_path: Path, keys: Keys) -> None:
    check_worker_safety(_cfg(tmp_path, keys, state={"backend": "redis", "redis_url": "redis://r"}), 8, {})
    check_worker_safety(_cfg(tmp_path, keys, dev={"allow_memory_multiworker": True}), 8, {})


def _write_config(tmp_path: Path, keys: Keys, **sections: dict[str, Any]) -> Path:
    raw = base_config(tmp_path, keys)
    for name, values in sections.items():
        raw.setdefault(name, {}).update(values)
    path = tmp_path / "gateway.yaml"
    path.write_text(yaml.safe_dump(raw), encoding="utf-8")
    return path


def test_cli_refuses_memory_with_workers(
    tmp_path: Path, keys: Keys, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    path = _write_config(tmp_path, keys)
    monkeypatch.setattr(cli.uvicorn, "run", lambda *a, **k: pytest.fail("must not start"))
    with pytest.raises(SystemExit) as exc:
        cli.main(["--config", str(path), "--workers", "3"])
    assert exc.value.code == 2
    assert "state.backend 'memory' cannot be used with 3 workers" in capsys.readouterr().err


def test_cli_single_and_multi_worker_runs(
    tmp_path: Path, keys: Keys, monkeypatch: pytest.MonkeyPatch
) -> None:
    calls: list[tuple[Any, dict[str, Any]]] = []
    monkeypatch.setattr(cli.uvicorn, "run", lambda app, **kw: calls.append((app, kw)))
    monkeypatch.delenv("WEB_CONCURRENCY", raising=False)
    path = _write_config(tmp_path, keys)
    cli.main(["--config", str(path)])
    assert not isinstance(calls[0][0], str) and "workers" not in calls[0][1]
    redis_path = _write_config(tmp_path, keys, state={"backend": "redis", "redis_url": "redis://r"})
    monkeypatch.setenv("ACI_GATEWAY_CONFIG", "unused")
    cli.main(["--config", str(redis_path), "--workers", "2"])
    app, kw = calls[1]
    assert app == "aci_gateway.__main__:app_factory" and kw["factory"] and kw["workers"] == 2
    monkeypatch.setenv("ACI_GATEWAY_CONFIG", str(redis_path))  # memory lock is held by the 1st app
    assert cli.app_factory().title.startswith("ACI gateway")


# --- recheck N5: exclusive process lock for the memory backend -----------------------------------


async def test_memory_lock_refuses_second_process(tmp_path: Path) -> None:
    import multiprocessing

    from aci_gateway.state import StateConfig, StateStoreError, build_state_store

    lock = tmp_path / "var" / "aci.db.memory.lock"
    first = build_state_store(StateConfig(), lock_path=lock)
    ctx = multiprocessing.get_context("spawn")
    with ctx.Pool(1) as pool:  # a real second process
        assert "already used by another process" in pool.apply(_try_lock, (str(lock),))
    with pytest.raises(StateStoreError, match="already used by another process"):
        build_state_store(StateConfig(), lock_path=lock)  # same process, second store
    await first.aclose()
    second = build_state_store(StateConfig(), lock_path=lock)  # released by aclose
    await second.aclose()
    assert lock.read_text().strip().isdigit()  # holder pid for operators


def _try_lock(path: str) -> str:
    from aci_gateway.state import StateConfig, StateStoreError, build_state_store

    try:
        build_state_store(StateConfig(), lock_path=Path(path))
    except StateStoreError as exc:
        return str(exc)
    return "acquired"


def test_memory_lock_path(tmp_path: Path, keys: Keys) -> None:
    from aci_gateway.state import memory_lock_path

    cfg = _cfg(tmp_path, keys, metering={"db_path": "var/aci.db"})
    assert memory_lock_path(cfg) == tmp_path / "var" / "aci.db.memory.lock"
    assert memory_lock_path(_cfg(tmp_path, keys, metering={"db_path": ":memory:"})) is None
    assert memory_lock_path(
        _cfg(tmp_path, keys, state={"backend": "redis", "redis_url": "redis://r"})
    ) is None
    assert memory_lock_path(_cfg(tmp_path, keys, dev={"allow_memory_multiworker": True})) is None
