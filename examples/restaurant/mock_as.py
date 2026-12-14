"""DEV-ONLY mock authorization server: CIBA poll mode (backchannel + token endpoint).

Stands in for the user's phone approving/denying the gateway's step-up request.
Decision switch: env MOCK_AS_DECISION=approve|deny (default approve), changeable at runtime with
POST /control {"decision": "approve"|"deny"} (add "user": "<sub>" to set one user's phone only;
GET /control shows both). GET /requests lists recent requests. The first poll always answers
authorization_pending so the gateway's polling loop is exercised.

Run: uvicorn mock_as:app --port 9200
"""

from __future__ import annotations

import os
import secrets
import time
from collections import OrderedDict
from typing import Any
from urllib.parse import parse_qsl

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse

CIBA_GRANT = "urn:openid:params:grant-type:ciba"
DECISIONS = ("approve", "deny")
MAX_REQUESTS = 200

app = FastAPI(title="mock CIBA AS (dev only)")
state: dict[str, Any] = {
    "decision": os.environ.get("MOCK_AS_DECISION", "approve"),
    "user_decisions": {},  # login_hint (= user sub) -> decision, overrides "decision"
    "requests": OrderedDict(),  # auth_req_id -> {"login_hint", "binding_message", "scope", ...}
}


@app.get("/healthz")
async def healthz() -> dict[str, str]:
    return {"status": "ok"}


@app.post("/control")
async def control(request: Request) -> JSONResponse:
    body = await request.json()
    body = body if isinstance(body, dict) else {}
    decision, user = body.get("decision"), body.get("user")
    if decision not in DECISIONS:
        return JSONResponse({"error": "decision must be approve or deny"}, status_code=400)
    if user is None:
        state["decision"] = decision
    elif isinstance(user, str) and 0 < len(user) <= 128:
        state["user_decisions"][user] = decision
    else:
        return JSONResponse({"error": "user must be a non-empty string"}, status_code=400)
    return JSONResponse(_control_view())


@app.get("/control")
async def control_view() -> dict[str, Any]:
    return _control_view()


def _control_view() -> dict[str, Any]:
    return {"decision": state["decision"], "user_decisions": dict(state["user_decisions"])}


@app.get("/requests")
async def recent_requests(limit: int = 30) -> list[dict[str, Any]]:
    """Newest first: what each user's phone displayed and how it was answered."""
    items = list(state["requests"].items())[-max(1, min(limit, MAX_REQUESTS)):]
    return [{"auth_req_id": k, **v} for k, v in reversed(items)]


@app.get("/requests/last")
async def last_request() -> dict[str, Any]:
    """What the user's phone would display (binding_message rendered by the gateway)."""
    if not state["requests"]:
        return {}
    auth_req_id, req = list(state["requests"].items())[-1]
    return {"auth_req_id": auth_req_id, **req}


async def _form(request: Request) -> dict[str, str]:
    return dict(parse_qsl((await request.body()).decode("utf-8")))


@app.post("/bc-authorize")
async def backchannel(request: Request) -> JSONResponse:
    form = await _form(request)
    if not form.get("client_id"):
        return JSONResponse({"error": "invalid_client"}, status_code=401)
    if not form.get("login_hint"):
        return JSONResponse({"error": "invalid_request"}, status_code=400)
    auth_req_id = f"ar_{secrets.token_urlsafe(12)}"
    hint = form["login_hint"]
    state["requests"][auth_req_id] = {
        "login_hint": hint, "binding_message": form.get("binding_message", ""),
        "scope": form.get("scope", ""), "polls": 0, "at": time.time(),
        "decision": state["user_decisions"].get(hint, state["decision"]),
    }
    while len(state["requests"]) > MAX_REQUESTS:
        state["requests"].popitem(last=False)
    return JSONResponse({"auth_req_id": auth_req_id, "expires_in": 120, "interval": 1})


@app.post("/token")
async def token(request: Request) -> JSONResponse:
    form = await _form(request)
    req = state["requests"].get(form.get("auth_req_id", ""))
    if form.get("grant_type") != CIBA_GRANT or req is None:
        return JSONResponse({"error": "invalid_grant"}, status_code=400)
    req["polls"] += 1
    if req["polls"] == 1:
        return JSONResponse({"error": "authorization_pending"}, status_code=400)
    req["outcome"] = "denied" if req["decision"] == "deny" else "approved"
    if req["decision"] == "deny":
        return JSONResponse({"error": "access_denied"}, status_code=400)
    return JSONResponse({"access_token": secrets.token_urlsafe(16), "token_type": "Bearer",
                         "expires_in": 60})
