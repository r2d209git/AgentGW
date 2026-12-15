"""Shared fixtures: keys, config, signed-request helpers, mocked upstream (no network)."""

from __future__ import annotations

import json
import uuid
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import agentgw_core
import httpx
import pytest
import yaml

from agentgw.app import create_app
from agentgw.ciba import ApprovalOutcome
from agentgw.config import GatewayConfig, load_config
from agentgw.directory import DirectoryBlocked, DirectoryUnavailable
from agentgw.state import MemoryStateStore

BASE_URL = "https://api.example.co.kr"
AUTHORITY = "api.example.co.kr"
ISSUER = "https://auth.example.co.kr"
RESOURCE = BASE_URL + "/mcp"
DIRECTORY_URL = "https://agent.example/.well-known/http-message-signatures-directory"
UPSTREAM = "http://upstream.test"
T0 = 1_765_180_800.0


class FakeClock:
    def __init__(self, now: float = T0) -> None:
        self.now = now

    def __call__(self) -> float:
        return self.now


@dataclass
class StaticFetcher:
    """KeyDirectoryFetcher test double."""

    directories: dict[str, str] = field(default_factory=dict)
    blocked: set[str] = field(default_factory=set)

    async def fetch(self, url: str) -> str:
        if url in self.blocked:
            raise DirectoryBlocked(f"blocked: {url}")
        if url not in self.directories:
            raise DirectoryUnavailable(f"unavailable: {url}")
        return self.directories[url]

    def mark_verified(self, url: str) -> None:
        """No-op: the static directory has no refresh budget to earn."""


@dataclass
class FakeCiba:
    """CibaClient test double: returns a configurable outcome and records requests."""

    status: str = "approved"
    requests: list[dict[str, str]] = field(default_factory=list)

    async def request_approval(
        self, *, login_hint: str, binding_message: str, scope: str
    ) -> ApprovalOutcome:
        self.requests.append({"login_hint": login_hint, "binding_message": binding_message,
                              "scope": scope})
        ref = None if self.status == "denied" else f"auth-req-{len(self.requests)}"
        return ApprovalOutcome(self.status, ref)  # type: ignore[arg-type]


DEFAULT_RAR = [{"type": "aci_purchase", "actions": ["reserve", "pay_deposit"],
                "merchant": "example.co.kr", "max_amount": {"currency": "KRW", "value": 100000},
                "max_uses": 5}]


@dataclass(frozen=True)
class Keys:
    agent: str
    agent_kid: str
    other_agent: str
    as_key: str
    other_as: str
    receipt: str


def jwks_of(*private_jwks: str) -> str:
    return json.dumps({"keys": [json.loads(agentgw_core.public_jwk(k)) for k in private_jwks]})


@pytest.fixture(scope="session")
def keys() -> Keys:
    agent = agentgw_core.generate_ed25519_jwk()
    return Keys(
        agent=agent,
        agent_kid=agentgw_core.jwk_thumbprint(agentgw_core.public_jwk(agent)),
        other_agent=agentgw_core.generate_ed25519_jwk(),
        as_key=agentgw_core.generate_ed25519_jwk("as-1"),
        other_as=agentgw_core.generate_ed25519_jwk("as-1"),
        receipt=agentgw_core.generate_ed25519_jwk("rcpt-1"),
    )


def base_config(tmp_path: Path, keys: Keys) -> dict[str, Any]:
    (tmp_path / "as.jwks.json").write_text(jwks_of(keys.as_key))
    (tmp_path / "receipt.jwk.json").write_text(keys.receipt)
    return {
        "public_base_url": BASE_URL,
        "service": {"name": "예시레스토랑", "operator": "example.co.kr",
                    "terms": "https://example.co.kr/aci-terms"},
        "upstream": {"type": "rest", "base_url": UPSTREAM, "timeout_s": 5},
        "authorization": {
            "authorization_servers": [ISSUER], "issuer": ISSUER, "jwks_file": "as.jwks.json",
            "ciba": {"endpoint": ISSUER + "/bc-authorize", "token_endpoint": ISSUER + "/token",
                     "client_id": "agentgw"},
            "scopes": {
                "aci:read": {"risk": "low"},
                "aci:purchase": {"risk": "high", "consent": "per-transaction", "step_up": "ciba"},
                "aci:cancel": {"risk": "medium", "consent": "per-transaction"},
            },
        },
        "agents": {"registered_only": True, "allowed_directories": [DIRECTORY_URL]},
        "signature": {"max_age_s": 60},
        "limits": {"rpm_per_agent": 600, "rpm_per_user": 30, "max_body_bytes": 4096},
        "metering": {"db_path": "agentgw.db", "price_krw": {"aci:read": 0, "aci:purchase": 50}},
        "receipts": {"signing_key_file": "receipt.jwk.json"},
        "tools": {
            "reservation.search": {
                "scope": "aci:read", "description": "Search availability",
                "input_schema": {"type": "object", "properties": {
                    "date": {"type": "string"}, "party_size": {"type": "integer"}}},
                "rest": {"method": "GET", "path": "/reservations/availability"},
            },
            "reservation.create": {
                "scope": "aci:purchase", "mutating": True, "result": "/status",
                "amount": {"value": "/deposit", "currency_const": "KRW"},
                "action": "pay_deposit",
                "input_schema": {"type": "object", "required": ["date", "party_size", "deposit"],
                                 "properties": {"date": {"type": "string"},
                                                "time": {"type": "string"},
                                                "party_size": {"type": "integer", "minimum": 1},
                                                "deposit": {"type": "number", "minimum": 0}}},
                "approval_message": "{service} {date} {party_size}인, 예약금 {deposit:,}원 결제",
                "rest": {"method": "POST", "path": "/reservations"},
            },
            "reservation.cancel": {
                "scope": "aci:cancel", "mutating": True,
                "input_schema": {"type": "object", "required": ["reservation_id"],
                                 "properties": {"reservation_id": {"type": "string"}}},
                "rest": {"method": "DELETE", "path": "/reservations/{reservation_id}"},
            },
        },
        "base_dir": str(tmp_path),
    }


def default_upstream(request: httpx.Request) -> httpx.Response:
    """Restaurant-like REST upstream."""
    path = request.url.path
    if path == "/reservations/availability":
        return httpx.Response(200, json={"date": request.url.params.get("date"),
                                         "slots": ["18:00", "19:30"]})
    if path == "/reservations" and request.method == "POST":
        body = json.loads(request.content)
        if body.get("party_size", 1) > 8:
            return httpx.Response(422, json={"error": "party too large"})
        return httpx.Response(201, json={"id": "r-1", "status": "confirmed", **body})
    if path.startswith("/reservations/") and request.method == "DELETE":
        return httpx.Response(200, json={"id": path.rsplit("/", 1)[1], "status": "cancelled"})
    return httpx.Response(404, json={"error": "not found"})


@dataclass
class Env:
    """Everything a test needs to drive the gateway."""

    client: httpx.AsyncClient
    app: Any
    keys: Keys
    clock: FakeClock
    fetcher: StaticFetcher
    upstream_requests: list[httpx.Request]
    ciba: FakeCiba
    store: MemoryStateStore

    def token(self, signing_key: str | None = None, typ: str = "at+jwt", **claims: Any) -> str:
        payload: dict[str, Any] = {
            "iss": ISSUER, "aud": RESOURCE, "sub": "user-8f2c",
            "scope": "aci:read aci:purchase aci:cancel", "iat": int(self.clock.now),
            "exp": int(self.clock.now) + 3600, "jti": "tok-1",
            "act": {"sub": "agent:planner@agent.example",
                    "act": {"sub": "agent:booking@agent.example"}},
            "authorization_details": DEFAULT_RAR,
        }
        payload.update(claims)
        payload = {k: v for k, v in payload.items() if v is not None}
        raw = json.dumps(payload).encode()
        return agentgw_core.jws_sign(raw, signing_key or self.keys.as_key, typ)

    def signed_headers(
        self, body: bytes, *, agent_key: str | None = None, nonce: str | None = "auto",
        created: int | None = None, components: list[str] | None = None,
        directory: str = DIRECTORY_URL, path: str = "/mcp", tag: str | None = "web-bot-auth",
        authority: str = AUTHORITY, bound: dict[str, str] | None = None,
    ) -> dict[str, str]:
        """Sign like a Web Bot Auth agent; `bound` headers (authorization, dpop) are covered."""
        headers = {"signature-agent": f'"{directory}"', **(bound or {})}
        comps = components or ["@method", "@authority", "@path", "signature-agent", *(bound or {})]
        if nonce == "auto":
            nonce = uuid.uuid4().hex
        if body:
            headers["content-digest"] = agentgw_core.content_digest(body)
            if components is None:
                comps = [*comps, "content-digest"]
        sig_input, sig = agentgw_core.sign_http_signature(
            "POST", authority, path, None, headers, comps, agent_key or self.keys.agent,
            created if created is not None else int(self.clock.now), None, nonce, tag,
        )
        return {**headers, "signature-input": sig_input, "signature": sig}

    def auth_headers(self, body: bytes, token: str | None = None, **kw: Any) -> dict[str, str]:
        """Signed headers with the (covered) Authorization header included."""
        auth = {"authorization": f"Bearer {token or self.token()}"}
        return {**self.signed_headers(body, bound=auth, **kw), **auth}

    async def rpc(
        self, method: str, params: dict[str, Any] | None = None, *, msg_id: Any = 1,
        token: str | None = None, extra: dict[str, str] | None = None, **sign_kw: Any,
    ) -> httpx.Response:
        msg: dict[str, Any] = {"jsonrpc": "2.0", "method": method}
        if msg_id is not None:
            msg["id"] = msg_id
        if params is not None:
            msg["params"] = params
        return await self.post_raw(json.dumps(msg).encode(), token=token, extra=extra, **sign_kw)

    async def post_raw(
        self, body: bytes, *, token: str | None = None, extra: dict[str, str] | None = None,
        idempotency_key: str | None = "auto", **sign_kw: Any,
    ) -> httpx.Response:
        extra = {k.lower(): v for k, v in (extra or {}).items()}
        bound = {"authorization": extra.pop("authorization", f"Bearer {token or self.token()}")}
        if "dpop" in extra:
            bound["dpop"] = extra.pop("dpop")
        if not sign_kw.pop("bind", True):  # simulate a legacy agent that does not cover them
            extra.update(bound)
            bound = {}
        headers = {"content-type": "application/json",
                   **self.signed_headers(body, bound=bound, **sign_kw)}
        if idempotency_key == "auto":
            headers["idempotency-key"] = f'"k-{uuid.uuid4().hex}"'
        elif idempotency_key is not None:
            headers["idempotency-key"] = idempotency_key
        headers.update(extra)
        return await self.client.post("/mcp", content=body, headers=headers)

    async def call_tool(self, name: str, arguments: dict[str, Any], **kw: Any) -> httpx.Response:
        return await self.rpc("tools/call", {"name": name, "arguments": arguments}, **kw)


MakeEnv = Callable[..., Env]


@pytest.fixture
def make_env(tmp_path: Path, keys: Keys) -> MakeEnv:
    def _make(
        overrides: Callable[[dict[str, Any]], None] | None = None,
        upstream: Callable[[httpx.Request], httpx.Response] = default_upstream,
        *,
        from_file: bool = False,
    ) -> Env:
        raw = base_config(tmp_path, keys)
        if overrides:
            overrides(raw)
        if from_file:  # phase 4: a real gateway.yaml so ConfigManager can write it back
            path = tmp_path / "gateway.yaml"
            path.write_text(yaml.safe_dump({k: v for k, v in raw.items() if k != "base_dir"},
                                           allow_unicode=True, sort_keys=False))
            cfg = load_config(path)
        else:
            cfg = GatewayConfig.model_validate(raw)
        seen: list[httpx.Request] = []

        def _handler(request: httpx.Request) -> httpx.Response:
            seen.append(request)
            return upstream(request)

        clock = FakeClock()
        fetcher = StaticFetcher({DIRECTORY_URL: jwks_of(keys.agent)})
        up_client = httpx.AsyncClient(transport=httpx.MockTransport(_handler))
        ciba = FakeCiba()
        store = MemoryStateStore(clock=clock)
        app = create_app(cfg, http_client=up_client, directory_fetcher=fetcher, clock=clock,
                         state_store=store, ciba_client=ciba)
        client = httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url=BASE_URL)
        return Env(client, app, keys, clock, fetcher, seen, ciba, store)

    return _make


@pytest.fixture
def env(make_env: MakeEnv) -> Env:
    return make_env()
