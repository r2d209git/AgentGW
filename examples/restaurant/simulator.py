"""Live AgentGW simulation (DEV ONLY): two mock agents call the real gateway in a loop.

Serves a control/verification page on 127.0.0.1:8007 (pause, speed, run one scenario, CIBA
phone decisions, expected-vs-actual feed, notes saved to var/sim-notes.md). Every result is also
appended to var/sim-results.jsonl. Started by run_sim.sh; run alone with:

  python simulator.py [--gateway http://127.0.0.1:8000] [--host 127.0.0.1] [--port 8007]

On a non-loopback --host every /api call needs the token written to var/sim-token.txt
(the page takes it from the URL fragment #t=<token>, which browsers never send to the server).
"""

from __future__ import annotations

import argparse
import asyncio
import json
import logging
import hmac
import ipaddress
import os
import random
import secrets
from collections import Counter, deque
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

import httpx
import uvicorn
from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse, Response

from sim_scenarios import SCENARIOS, AgentCtx, Result, make_agents, pick, run_scenario

HERE = Path(__file__).resolve().parent
VAR = HERE / "var"
RESULTS_FILE = VAR / "sim-results.jsonl"
NOTES_FILE = VAR / "sim-notes.md"
TOKEN_FILE = VAR / "sim-token.txt"
PAGE = HERE / "sim_dashboard.html"
MOCK_AS = "http://127.0.0.1:9200"
CONSOLE_PORT = int(os.environ.get("AGENTGW_CONSOLE_PORT", "8010"))
DENY_USERS = ("user-b2-deny",)
MAX_RESULTS = 400
MAX_NOTES = 200_000
log = logging.getLogger("simulator")


class Sim:
    def __init__(self, gateway: str) -> None:
        self.gateway = gateway
        self.agents: dict[str, AgentCtx] = {}
        self.locks: dict[str, asyncio.Lock] = {}
        self.enabled: dict[str, bool] = {}
        self.paused = False
        self.interval_s = 4.0
        self.results: deque[dict[str, Any]] = deque(maxlen=MAX_RESULTS)
        self.counts: Counter[tuple[str, str, str]] = Counter()  # (agent, scenario, outcome)
        self.seq = 0

    async def start(self) -> list[asyncio.Task[None]]:
        self.agents = await asyncio.to_thread(make_agents, self.gateway)
        for name in self.agents:
            self.locks[name] = asyncio.Lock()
            self.enabled[name] = True
        async with httpx.AsyncClient(timeout=5) as http:
            for user in DENY_USERS:
                await http.post(f"{MOCK_AS}/control", json={"decision": "deny", "user": user})
        return [asyncio.create_task(self._loop(name)) for name in self.agents]

    async def run_one(self, agent: str, scenario_key: str | None = None) -> dict[str, Any]:
        scenario = pick(agent, scenario_key)
        async with self.locks[agent]:
            result: Result = await asyncio.to_thread(run_scenario, self.agents[agent], scenario)
        return self._record(result)

    def _record(self, result: Result) -> dict[str, Any]:
        self.seq += 1
        item = {"seq": self.seq, **result.as_dict()}
        outcome = "skip" if result.skipped else ("pass" if result.ok else "fail")
        self.counts[(result.agent, result.scenario, outcome)] += 1
        self.results.appendleft(item)
        with RESULTS_FILE.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(item, ensure_ascii=False) + "\n")
        if outcome == "fail":
            log.warning("FAIL %s/%s %s", result.agent, result.scenario,
                        [s for s in item["steps"] if not s["ok"]])
        return item

    async def _loop(self, agent: str) -> None:
        await asyncio.sleep(random.uniform(0.5, 2.0))
        while True:
            if not self.paused and self.enabled[agent]:
                try:
                    await self.run_one(agent)
                except Exception:  # keep the simulation alive; the error is in the log
                    log.exception("scenario loop error agent=%s", agent)
            await asyncio.sleep(self.interval_s * random.uniform(0.6, 1.4))

    def state(self, since: int) -> dict[str, Any]:
        agents = []
        for name, ctx in self.agents.items():
            scenarios = [{"key": s.key, "title": s.title,
                          **{o: self.counts[(name, s.key, o)] for o in ("pass", "fail", "skip")}}
                         for s in SCENARIOS[name]]
            agents.append({"name": name, "label": ctx.label, "enabled": self.enabled[name],
                           "directory": ctx.directory_url, "users": ctx.users,
                           "held": len(ctx.held), "scenarios": scenarios})
        new = [r for r in self.results if r["seq"] > since]
        return {"paused": self.paused, "interval_s": self.interval_s, "seq": self.seq,
                "agents": agents, "results": new[:150], "console_port": CONSOLE_PORT,
                "gateway": self.gateway}


async def _body(request: Request) -> dict[str, Any]:
    # a custom header forces a CORS preflight, so other web pages cannot drive this API
    if request.headers.get("x-sim") != "1":
        raise HTTPException(403, "missing X-Sim header")
    data = await request.json()
    if not isinstance(data, dict):
        raise HTTPException(400, "JSON object expected")
    return data


def _is_loopback(host: str) -> bool:
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return host == "localhost"


def issue_token() -> str:
    """Token for a non-loopback bind, kept owner-only in var/sim-token.txt across restarts
    (delete the file to rotate it)."""
    VAR.mkdir(exist_ok=True)
    if TOKEN_FILE.exists():
        kept = TOKEN_FILE.read_text(encoding="utf-8").strip()
        if len(kept) >= 24:
            return kept
    token = secrets.token_urlsafe(24)
    fd = os.open(TOKEN_FILE, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as fh:
        fh.write(token + "\n")
    return token


def build_app(gateway: str, token: str | None = None) -> FastAPI:
    sim = Sim(gateway)

    @asynccontextmanager
    async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
        VAR.mkdir(exist_ok=True)
        tasks = await sim.start()
        yield
        for task in tasks:
            task.cancel()

    app = FastAPI(title="AgentGW simulator (dev only)", lifespan=lifespan, docs_url=None,
                  redoc_url=None, openapi_url=None)

    @app.middleware("http")
    async def require_token(request: Request, call_next):  # type: ignore[no-untyped-def]
        if token is not None and request.url.path.startswith("/api/"):
            given = request.headers.get("x-sim-token", "")
            if not hmac.compare_digest(given.encode(), token.encode()):
                return Response('{"detail":"simulator token required"}', status_code=401,
                                media_type="application/json")
        return await call_next(request)

    @app.get("/", response_class=HTMLResponse)
    async def page() -> HTMLResponse:
        return HTMLResponse(PAGE.read_text(encoding="utf-8"), headers={
            "Content-Security-Policy": "default-src 'self'; script-src 'unsafe-inline'; "
                                       "style-src 'unsafe-inline'; connect-src 'self'",
            "Cache-Control": "no-store"})

    @app.get("/api/state")
    async def state(since: int = 0) -> dict[str, Any]:
        return sim.state(since)

    @app.post("/api/control")
    async def control(request: Request) -> dict[str, Any]:
        data = await _body(request)
        if isinstance(data.get("paused"), bool):
            sim.paused = data["paused"]
        if isinstance(data.get("interval_s"), (int, float)):
            sim.interval_s = min(max(float(data["interval_s"]), 0.5), 60.0)
        agent, enabled = data.get("agent"), data.get("enabled")
        if agent in sim.enabled and isinstance(enabled, bool):
            sim.enabled[agent] = enabled
        return {"paused": sim.paused, "interval_s": sim.interval_s, "enabled": sim.enabled}

    @app.post("/api/run")
    async def run(request: Request) -> dict[str, Any]:
        data = await _body(request)
        agent, key = data.get("agent"), data.get("scenario")
        if agent not in sim.agents or key not in {s.key for s in SCENARIOS[agent]}:
            raise HTTPException(404, "unknown agent or scenario")
        return await sim.run_one(agent, key)

    @app.get("/api/phone")
    async def phone() -> JSONResponse:
        async with httpx.AsyncClient(timeout=5) as http:
            reqs = (await http.get(f"{MOCK_AS}/requests", params={"limit": 20})).json()
            ctl = (await http.get(f"{MOCK_AS}/control")).json()
        return JSONResponse({"requests": reqs, "control": ctl})

    @app.post("/api/phone")
    async def phone_decision(request: Request) -> JSONResponse:
        data = await _body(request)
        payload: dict[str, Any] = {"decision": data.get("decision")}
        if data.get("user"):
            payload["user"] = data["user"]
        async with httpx.AsyncClient(timeout=5) as http:
            resp = await http.post(f"{MOCK_AS}/control", json=payload)
        return JSONResponse(resp.json(), status_code=resp.status_code)

    @app.get("/api/notes")
    async def notes() -> dict[str, str]:
        text = NOTES_FILE.read_text(encoding="utf-8") if NOTES_FILE.exists() else ""
        return {"text": text, "path": str(NOTES_FILE)}

    @app.post("/api/notes")
    async def save_notes(request: Request) -> dict[str, Any]:
        text = (await _body(request)).get("text")
        if not isinstance(text, str) or len(text) > MAX_NOTES:
            raise HTTPException(400, "text too long or missing")
        NOTES_FILE.write_text(text, encoding="utf-8")
        return {"saved": len(text), "path": str(NOTES_FILE)}

    return app


def main() -> None:
    parser = argparse.ArgumentParser(description="AgentGW live simulation")
    parser.add_argument("--gateway", default="http://127.0.0.1:8000")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8007)
    args = parser.parse_args()
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    logging.getLogger("httpx").setLevel(logging.WARNING)
    token = None if _is_loopback(args.host) else issue_token()
    uvicorn.run(build_app(args.gateway, token), host=args.host, port=args.port,
                log_level="warning")


if __name__ == "__main__":
    main()
