"""Demo agent key directory (Web Bot Auth) with signed responses (Phase 3).

/.well-known/http-message-signatures-directory          -> JWKS signed by the agent key itself
/unsigned/.well-known/http-message-signatures-directory -> same JWKS, no signature (must be rejected)
/foreign/.well-known/http-message-signatures-directory  -> same JWKS, signed by another key (rejected)
/b/...                                                  -> the same three routes for agent B
                                                           (run_sim.sh serves agent B from a second instance on :9110)

Each response is re-signed per request (expires = now + 3600) over ("@authority";req), where
@authority is the authority of the directory request URL.
Run: uvicorn agent_directory:app --port 9100
"""

from __future__ import annotations

import json
import time
from pathlib import Path

import agentgw_core
from fastapi import FastAPI, Request, Response

HERE = Path(__file__).resolve().parent
# prefix -> (public directory, private signing key)
AGENTS = {
    "": (HERE / "keys" / "agent-directory.json", HERE / "keys" / "agent.jwk.json"),
    "/b": (HERE / "keys" / "agent-b-directory.json", HERE / "keys" / "agent-b.jwk.json"),
}
MEDIA_TYPE = "application/http-message-signatures-directory+json"
WELL_KNOWN = "/.well-known/http-message-signatures-directory"
SIGNATURE_VALIDITY_S = 3600
DEFAULT_PORTS = {"http": 80, "https": 443}

app = FastAPI(title="Demo agent key directory")
_FOREIGN_KEY = agentgw_core.generate_ed25519_jwk()  # never published: its signatures must not count


def _authority(request: Request) -> str:
    host = (request.url.hostname or "").lower()
    port = request.url.port
    if port is None or port == DEFAULT_PORTS.get(request.url.scheme):
        return host
    return f"{host}:{port}"


def _response(request: Request, prefix: str, private_jwk: str | None) -> Response:
    headers = {"Cache-Control": "max-age=300"}
    if private_jwk is not None:
        now = int(time.time())
        private_jwks = json.dumps({"keys": [json.loads(private_jwk)]})
        sig_input, sig = agentgw_core.sign_directory_response(
            _authority(request), private_jwks, now, now + SIGNATURE_VALIDITY_S)
        headers.update({"Signature-Input": sig_input, "Signature": sig})
    return Response(AGENTS[prefix][0].read_bytes(), media_type=MEDIA_TYPE, headers=headers)


def _own_key(prefix: str) -> str:
    return AGENTS[prefix][1].read_text(encoding="utf-8")


def _register(prefix: str) -> None:
    @app.get(prefix + WELL_KNOWN)
    def directory(request: Request) -> Response:
        return _response(request, prefix, _own_key(prefix))

    @app.get(prefix + "/unsigned" + WELL_KNOWN)
    def unsigned_directory(request: Request) -> Response:
        return _response(request, prefix, None)

    @app.get(prefix + "/foreign" + WELL_KNOWN)
    def foreign_directory(request: Request) -> Response:
        return _response(request, prefix, _FOREIGN_KEY)


for _prefix in AGENTS:
    _register(_prefix)
