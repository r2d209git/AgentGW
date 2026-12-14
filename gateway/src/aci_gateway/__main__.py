"""Run the gateway: `python -m aci_gateway [--config gateway.yaml] [--host H] [--port P] [--workers N]`."""

from __future__ import annotations

import argparse
import os
from pathlib import Path

import uvicorn
from fastapi import FastAPI

from aci_gateway.app import create_app
from aci_gateway.config import CONFIG_ENV_VAR, load_config
from aci_gateway.state import check_worker_safety
from aci_gateway.state.workers import configured_workers


def app_factory() -> FastAPI:
    """uvicorn factory used for multi-worker runs (config path from $ACI_GATEWAY_CONFIG)."""
    return create_app(load_config())


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(prog="aci_gateway", description="ACI gateway")
    parser.add_argument("--config", help="path to gateway.yaml (default: $ACI_GATEWAY_CONFIG)")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8000)
    parser.add_argument("--workers", type=int, default=None,
                        help="worker processes (default: $WEB_CONCURRENCY or 1)")
    args = parser.parse_args(argv)
    cfg = load_config(args.config)
    workers = configured_workers(args.workers)
    try:
        check_worker_safety(cfg, workers)
    except ValueError as exc:
        parser.exit(2, f"aci_gateway: error: {exc}\n")
    if workers <= 1:
        uvicorn.run(create_app(cfg), host=args.host, port=args.port, proxy_headers=False)
        return
    if args.config:
        os.environ[CONFIG_ENV_VAR] = str(Path(args.config).resolve())
    uvicorn.run("aci_gateway.__main__:app_factory", factory=True, workers=workers,
                host=args.host, port=args.port, proxy_headers=False)


if __name__ == "__main__":
    main()
