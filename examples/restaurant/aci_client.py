"""Demo agent HTTP client: RFC 9421 signatures (Web Bot Auth), DPoP proofs, Idempotency-Key.

Every POST is signed with the agent key. The signature covers Authorization and DPoP, binding
the agent identity to the user token and the proof-of-possession (gateway contract R2).
"""

from __future__ import annotations

import itertools
import json
import secrets
import time
from typing import Any
from urllib.parse import urlsplit

import agentgw_core
import httpx

DIRECTORY_BASE = "http://127.0.0.1:9100"
DIRECTORY_PATH = "/.well-known/http-message-signatures-directory"
DIRECTORY_URL = DIRECTORY_BASE + DIRECTORY_PATH
# Phase 3 negative cases served by agent_directory.py (same JWKS, bad directory signature)
UNSIGNED_DIRECTORY_URL = DIRECTORY_BASE + "/unsigned" + DIRECTORY_PATH
FOREIGN_DIRECTORY_URL = DIRECTORY_BASE + "/foreign" + DIRECTORY_PATH
# second agent for run_sim.sh: own key, served from its own origin (:9110) because ACI groups
# agents by the directory origin (Web Bot Auth identity)
AGENT_B_DIRECTORY_BASE = "http://127.0.0.1:9110"
AGENT_B_DIRECTORY_URL = AGENT_B_DIRECTORY_BASE + "/b" + DIRECTORY_PATH
AGENT_B_UNSIGNED_DIRECTORY_URL = AGENT_B_DIRECTORY_BASE + "/b/unsigned" + DIRECTORY_PATH
BASE_COMPONENTS = ["@method", "@authority", "@path", "signature-agent"]


class SignedMcpClient:
    """Minimal MCP-over-HTTP client for an AgentGW."""

    def __init__(self, endpoint: str, token: str, agent_jwk: str,
                 dpop_jwk: str | None = None, directory_url: str = DIRECTORY_URL) -> None:
        self._endpoint = endpoint
        self._directory = directory_url
        self._url = urlsplit(endpoint)
        self._token = token
        self._key = agent_jwk
        self._dpop = dpop_jwk
        self._ids = itertools.count(1)
        self._http = httpx.Client(timeout=60)

    def _auth_headers(self, token: str, dpop: bool) -> dict[str, str]:
        if not dpop or self._dpop is None:
            return {"authorization": f"Bearer {token}"}
        proof = agentgw_core.sign_dpop_proof(self._dpop, "POST", self._endpoint, int(time.time()),
                                         secrets.token_urlsafe(16), token)
        return {"authorization": f"DPoP {token}", "dpop": proof}

    def _signed_headers(self, body: bytes, bound: dict[str, str]) -> dict[str, str]:
        headers = {"signature-agent": f'"{self._directory}"', **bound,
                   "content-digest": agentgw_core.content_digest(body)}
        components = [*BASE_COMPONENTS, *bound, "content-digest"]
        now = int(time.time())
        sig_input, sig = agentgw_core.sign_http_signature(
            "POST", self._url.netloc, self._url.path, None, headers, components, self._key,
            now, now + 60, secrets.token_urlsafe(16), "web-bot-auth",
        )
        return {**headers, "signature-input": sig_input, "signature": sig}

    def prepare(self, method: str, params: dict[str, Any] | None = None, *,
                token: str | None = None, dpop: bool = True,
                idempotency_key: str | None = None) -> tuple[bytes, dict[str, str]]:
        """Build one signed JSON-RPC request (body, headers) without sending it."""
        msg: dict[str, Any] = {"jsonrpc": "2.0", "id": next(self._ids), "method": method}
        if params is not None:
            msg["params"] = params
        body = json.dumps(msg, ensure_ascii=False).encode("utf-8")
        headers = {
            "content-type": "application/json",
            "accept": "application/json, text/event-stream",
            "aci-version": "0.2",
            **self._signed_headers(body, self._auth_headers(token or self._token, dpop)),
        }
        if idempotency_key is not None:
            headers["idempotency-key"] = f'"{idempotency_key}"'  # RFC 8941 sf-string
        return body, headers

    def send(self, body: bytes, headers: dict[str, str]) -> httpx.Response:
        return self._http.post(self._endpoint, content=body, headers=headers)

    def call(self, method: str, params: dict[str, Any] | None = None, **kw: Any) -> httpx.Response:
        return self.send(*self.prepare(method, params, **kw))

    def tool(self, name: str, arguments: dict[str, Any], **kw: Any) -> httpx.Response:
        return self.call("tools/call", {"name": name, "arguments": arguments}, **kw)


def new_idempotency_key(prefix: str) -> str:
    return f"{prefix}-{secrets.token_urlsafe(9)}"
