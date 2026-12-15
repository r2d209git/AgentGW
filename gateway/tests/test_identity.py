"""L1 agent identity: signature errors, registration, directory failures, replay."""

from __future__ import annotations

import agentgw_core
import httpx
import pytest

from agentgw import errors
from agentgw.identity import directory_origin, parse_signature_agent, select_label
from agentgw.pipeline import normalize_authority
from conftest import DIRECTORY_URL, Env, MakeEnv, jwks_of

PING = b'{"jsonrpc":"2.0","id":1,"method":"ping"}'


def _detail(resp: httpx.Response) -> tuple[int, str, str | None]:
    body = resp.json()
    return resp.status_code, body["error"], body.get("detail")


async def test_missing_signature_headers(env: Env) -> None:
    resp = await env.client.post(
        "/mcp", content=PING, headers={"authorization": f"Bearer {env.token()}"}
    )
    assert _detail(resp) == (401, "aci_signature_invalid", "signature_missing")


async def test_signature_by_unknown_key(env: Env) -> None:
    resp = await env.rpc("ping", agent_key=env.keys.other_agent)
    assert _detail(resp) == (401, "aci_signature_invalid", "signature_unknown_key")


async def test_expired_signature(env: Env) -> None:
    resp = await env.rpc("ping", created=int(env.clock.now) - 600)
    assert _detail(resp) == (401, "aci_signature_invalid", "signature_expired")


async def test_missing_required_component(env: Env) -> None:
    resp = await env.rpc("ping", components=["@method", "@authority", "@path", "signature-agent"])
    assert _detail(resp) == (401, "aci_signature_invalid", "signature_missing_component")


async def test_wrong_path_breaks_signature(env: Env) -> None:
    resp = await env.rpc("ping", path="/other")
    assert _detail(resp) == (401, "aci_signature_invalid", "signature_invalid")


async def test_digest_mismatch(env: Env) -> None:
    headers = env.auth_headers(PING)
    tampered = b'{"jsonrpc":"2.0","id":2,"method":"ping"}'
    resp = await env.client.post("/mcp", content=tampered, headers=headers)
    assert _detail(resp) == (401, "aci_signature_invalid", "digest_mismatch")


async def test_malformed_digest_header(env: Env) -> None:
    headers = env.signed_headers(PING)
    headers["content-digest"] = "garbage"
    headers["authorization"] = f"Bearer {env.token()}"
    resp = await env.client.post("/mcp", content=PING, headers=headers)
    assert _detail(resp)[:2] == (401, "aci_signature_invalid")


async def test_unregistered_agent(env: Env) -> None:
    other = "https://rogue.example/.well-known/http-message-signatures-directory"
    env.fetcher.directories[other] = jwks_of(env.keys.agent)
    resp = await env.rpc("ping", directory=other)
    assert _detail(resp)[:2] == (403, "aci_agent_not_allowed")


async def test_open_registration_accepts_any_directory(make_env: MakeEnv) -> None:
    env = make_env(lambda c: c["agents"].update(registered_only=False))
    other = "https://other.example/.well-known/http-message-signatures-directory"
    env.fetcher.directories[other] = jwks_of(env.keys.agent)
    resp = await env.rpc("ping", directory=other)
    assert resp.status_code == 200


async def test_blocked_directory(env: Env) -> None:
    env.fetcher.blocked.add(DIRECTORY_URL)
    resp = await env.rpc("ping")
    assert _detail(resp)[:2] == (403, "aci_agent_not_allowed")


async def test_unavailable_directory_fails_closed(env: Env) -> None:
    env.fetcher.directories.clear()
    resp = await env.rpc("ping")
    assert _detail(resp) == (401, "aci_signature_invalid", "directory_unavailable")


async def test_nonce_replay(env: Env) -> None:
    headers = env.auth_headers(PING, nonce="n-123")
    first = await env.client.post("/mcp", content=PING, headers=headers)
    assert first.status_code == 200
    replay = await env.client.post("/mcp", content=PING, headers=headers)
    assert _detail(replay)[:2] == (401, "aci_signature_replay")
    fresh = await env.post_raw(PING, nonce="n-456")
    assert fresh.status_code == 200


async def test_require_nonce_is_default(env: Env) -> None:
    """R2: nonce is mandatory by default."""
    resp = await env.rpc("ping", nonce=None)
    assert _detail(resp) == (401, "aci_signature_invalid", "nonce_missing")
    assert (await env.rpc("ping", nonce="abc")).status_code == 200


async def test_nonce_optional_when_disabled(make_env: MakeEnv) -> None:
    env = make_env(lambda c: c["signature"].update(require_nonce=False))
    assert (await env.rpc("ping", nonce=None)).status_code == 200


async def test_authorization_must_be_covered(env: Env) -> None:
    """R2: a signature that does not cover Authorization cannot be reused with another token."""
    resp = await env.rpc("ping", bind=False)
    assert _detail(resp) == (401, "aci_signature_invalid", "signature_missing_component")


async def test_signature_bound_to_token(env: Env) -> None:
    """R2 scenario B: swapping the token under a captured signature fails."""
    headers = env.auth_headers(PING)
    headers["authorization"] = f"Bearer {env.token(sub='mallory')}"
    resp = await env.client.post("/mcp", content=PING, headers=headers)
    assert _detail(resp)[:2] == (401, "aci_signature_invalid")


async def test_foreign_authority_rejected(env: Env) -> None:
    """R2 scenario A: a request signed for another service is refused (421)."""
    headers = env.auth_headers(PING, authority="other-service.example")
    headers["host"] = "other-service.example"
    resp = await env.client.post("/mcp", content=PING, headers=headers)
    assert resp.status_code == 421
    assert resp.json()["error"] == "aci_bad_request"


async def test_dictionary_signature_agent(env: Env) -> None:
    headers = {"signature-agent": f'sig1="{DIRECTORY_URL}"',
               "content-digest": agentgw_core.content_digest(PING),
               "authorization": f"Bearer {env.token()}"}
    comps = ["@method", "@authority", "@path", "signature-agent", "authorization",
             "content-digest"]
    si, sig = agentgw_core.sign_http_signature(
        "POST", "api.example.co.kr", "/mcp", None, headers, comps, env.keys.agent,
        int(env.clock.now), None, "n-dict", "web-bot-auth",
    )
    headers.update({"signature-input": si, "signature": sig})
    resp = await env.client.post("/mcp", content=PING, headers=headers)
    assert resp.status_code == 200


async def test_tag_must_be_web_bot_auth(env: Env) -> None:
    for tag in (None, "other"):
        resp = await env.rpc("ping", tag=tag)
        assert _detail(resp) == (401, "aci_signature_invalid", "signature_tag_invalid")


async def test_default_port_is_normalized(env: Env) -> None:
    headers = env.auth_headers(PING)
    headers["host"] = "API.example.co.kr:443"
    resp = await env.client.post("/mcp", content=PING, headers=headers)
    assert resp.status_code == 200
    headers = env.auth_headers(PING, authority="api.example.co.kr:8443")
    headers["host"] = "api.example.co.kr:8443"  # not public_base_url's authority -> 421 (R2)
    resp = await env.client.post("/mcp", content=PING, headers=headers)
    assert resp.status_code == 421


def test_normalize_authority() -> None:
    assert normalize_authority("Example.com:443", "https") == "example.com"
    assert normalize_authority("example.com:80", "http") == "example.com"
    assert normalize_authority("example.com:80", "https") == "example.com:80"


def test_select_label_prefers_web_bot_auth() -> None:
    value = 'a=("@method");created=1;tag="other", b=("@path");created=1;tag="web-bot-auth"'
    assert select_label(value) == "b"
    assert select_label('x=("@method");created=1') == "x"
    with pytest.raises(errors.AciError):
        select_label("garbage")


def test_parse_signature_agent_forms() -> None:
    assert parse_signature_agent('"https://a.example/d"', "sig1") == "https://a.example/d"
    assert parse_signature_agent('sig2="https://b/d", sig1="https://a/d"', "sig1") == "https://a/d"
    with pytest.raises(errors.AciError):
        parse_signature_agent('sig2="https://b/d"', "sig1")
    with pytest.raises(errors.AciError):
        parse_signature_agent("https://unquoted", "sig1")


def test_directory_origin() -> None:
    assert directory_origin("https://Agent.Example:8443/x/y") == "https://agent.example:8443"
    with pytest.raises(errors.AciError):
        directory_origin("/relative")
