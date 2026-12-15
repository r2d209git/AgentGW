"""L2 user token verification (RFC 9068 JWT) and AS JWKS handling."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import agentgw_core
import httpx
import pytest

from agentgw import errors
from agentgw.config import GatewayConfig
from agentgw.tokens import AsJwksProvider, TokenVerifier, UserContext, parse_authorization
from conftest import ISSUER, Env, FakeClock, Keys, base_config, jwks_of


def _assert_token_invalid(resp: httpx.Response) -> None:
    assert resp.status_code == 401
    assert resp.json()["error"] == "aci_token_invalid"
    assert resp.headers["www-authenticate"] == (
        'Bearer resource_metadata="https://api.example.co.kr/.well-known/oauth-protected-resource"'
    )


async def test_missing_token(env: Env) -> None:
    body = b'{"jsonrpc":"2.0","id":1,"method":"ping"}'
    resp = await env.client.post("/mcp", content=body, headers=env.signed_headers(body))
    _assert_token_invalid(resp)


@pytest.mark.parametrize(
    "claims",
    [{"iss": "https://evil.example"}, {"aud": "https://other.example/mcp"},
     {"exp": 1_765_180_800 - 31}, {"nbf": 1_765_180_800 + 31}, {"sub": None},
     {"sub": ""}, {"scope": ["aci:read"]}, {"exp": None}],
)
async def test_bad_claims(env: Env, claims: dict[str, Any]) -> None:
    resp = await env.rpc("ping", token=env.token(**claims))
    _assert_token_invalid(resp)


async def test_leeway_accepts_recently_expired(env: Env) -> None:
    resp = await env.rpc("ping", token=env.token(exp=int(env.clock.now) - 20))
    assert resp.status_code == 200


async def test_wrong_typ(env: Env) -> None:
    _assert_token_invalid(await env.rpc("ping", token=env.token(typ="JWT")))
    _assert_token_invalid(await env.rpc("ping", token=env.token(typ="aci-receipt+jwt")))


async def test_wrong_signing_key(env: Env) -> None:
    _assert_token_invalid(await env.rpc("ping", token=env.token(signing_key=env.keys.other_as)))
    unknown = agentgw_core.generate_ed25519_jwk("as-unknown")
    _assert_token_invalid(await env.rpc("ping", token=env.token(signing_key=unknown)))


async def test_garbage_and_non_object_payload(env: Env) -> None:
    _assert_token_invalid(await env.rpc("ping", token="not.a.jwt"))
    list_payload = agentgw_core.jws_sign(b"[1,2]", env.keys.as_key, "at+jwt")
    _assert_token_invalid(await env.rpc("ping", token=list_payload))
    text_payload = agentgw_core.jws_sign(b"hello", env.keys.as_key, "at+jwt")
    _assert_token_invalid(await env.rpc("ping", token=text_payload))


async def test_dpop_scheme_with_unbound_token_rejected(env: Env) -> None:
    resp = await env.rpc("ping", extra={"authorization": f"DPoP {env.token()}"})
    assert resp.status_code == 401
    assert resp.headers["www-authenticate"].startswith('DPoP error="invalid_dpop_proof"')


def test_parse_authorization() -> None:
    assert parse_authorization("Bearer abc") == ("bearer", "abc")
    assert parse_authorization("bearer  abc ") == ("bearer", "abc")
    assert parse_authorization("DPoP abc") == ("dpop", "abc")
    assert parse_authorization("Bearer a b") is None
    assert parse_authorization("Basic abc") is None
    assert parse_authorization("Bearer") is None
    assert parse_authorization(None) is None


def test_delegation_chain() -> None:
    ctx = UserContext(sub="u", scopes=frozenset(), act={"sub": "a", "act": {"sub": "b"}})
    assert ctx.delegation == ["a", "b"]
    assert UserContext(sub="u", scopes=frozenset()).delegation == []


def _uri_cfg(tmp_path: Path, keys: Keys) -> GatewayConfig:
    raw = base_config(tmp_path, keys)
    raw["authorization"].pop("jwks_file")
    raw["authorization"]["jwks_uri"] = "https://auth.example.co.kr/jwks"
    return GatewayConfig.model_validate(raw)


def _token(signing_jwk: str, clock: FakeClock) -> str:
    claims = {"iss": ISSUER, "aud": "https://api.example.co.kr/mcp", "sub": "u",
              "scope": "aci:read", "exp": int(clock.now) + 60}
    return agentgw_core.jws_sign(json.dumps(claims).encode(), signing_jwk, "at+jwt")


async def test_jwks_uri_rotation_and_stale_fallback(tmp_path: Path, keys: Keys) -> None:
    cfg = _uri_cfg(tmp_path, keys)
    state: dict[str, Any] = {"jwks": jwks_of(keys.other_as), "fail": False}

    def handler(_req: httpx.Request) -> httpx.Response:
        if state["fail"]:
            return httpx.Response(503)
        return httpx.Response(200, text=state["jwks"])

    clock = FakeClock()
    client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    verifier = TokenVerifier(cfg, AsJwksProvider(cfg.authorization, cfg, client, clock), clock)
    with pytest.raises(errors.AciError):  # same kid, different key -> jws_invalid
        await verifier.verify(f"Bearer {_token(keys.as_key, clock)}")
    clock.now += 31  # past the min refresh interval: unknown kid forces a refresh
    rotated = agentgw_core.generate_ed25519_jwk("as-new")
    state["jwks"] = jwks_of(keys.as_key, rotated)
    ctx = await verifier.verify(f"Bearer {_token(rotated, clock)}")
    assert ctx.sub == "u" and ctx.scopes == frozenset({"aci:read"})
    state["fail"] = True
    clock.now += 400  # cache expired and refresh fails -> stale keys still served
    ctx = await verifier.verify(f"Bearer {_token(keys.as_key, clock)}")
    assert ctx.sub == "u"


async def test_jwks_uri_unavailable(tmp_path: Path, keys: Keys) -> None:
    cfg = _uri_cfg(tmp_path, keys)
    client = httpx.AsyncClient(transport=httpx.MockTransport(lambda r: httpx.Response(500)))
    clock = FakeClock()
    verifier = TokenVerifier(cfg, AsJwksProvider(cfg.authorization, cfg, client, clock), clock)
    with pytest.raises(errors.AciError) as info:
        await verifier.verify(f"Bearer {_token(keys.as_key, clock)}")
    assert info.value.code == "aci_token_invalid"
