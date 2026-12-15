"""L2 user token: RFC 9068 JWT access tokens issued by the service's authorization server."""

from __future__ import annotations

import json
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

import agentgw_core
import httpx

from agentgw import errors
from agentgw.config import AuthorizationConfig, GatewayConfig

ACCEPTED_TYP = frozenset({"at+jwt", "application/at+jwt"})
JWKS_CACHE_TTL_S = 300
JWKS_MIN_REFRESH_S = 30


@dataclass(frozen=True)
class UserContext:
    sub: str
    scopes: frozenset[str]
    act: dict[str, Any] | None = None
    jti: str | None = None
    client_id: str | None = None
    claims: dict[str, Any] = field(default_factory=dict)
    token: str = ""  # raw access token (for the DPoP `ath` check)
    scheme: str = "bearer"  # "bearer" | "dpop"
    cnf_jkt: str | None = None  # RFC 9449 key binding (cnf.jkt)
    exp: float = 0.0

    @property
    def authorization_details(self) -> Any:
        return self.claims.get("authorization_details")

    @property
    def delegation(self) -> list[str]:
        """Actor chain from the (nested) RFC 8693 `act` claim, outermost first."""
        chain: list[str] = []
        node = self.act
        while isinstance(node, dict) and isinstance(node.get("sub"), str):
            chain.append(node["sub"])
            node = node.get("act")
        return chain


class AsJwksProvider:
    """AS public keys from a static file or a cached jwks_uri."""

    def __init__(
        self, auth: AuthorizationConfig, cfg: GatewayConfig,
        client: httpx.AsyncClient, clock: Callable[[], float],
    ) -> None:
        self._uri = auth.jwks_uri
        self._client = client
        self._clock = clock
        self._cached: str | None = None
        self._fetched_at = float("-inf")
        if auth.jwks_file is not None:
            self._cached = cfg.resolve_path(auth.jwks_file).read_text(encoding="utf-8")

    async def get(self, force_refresh: bool = False) -> str:
        if self._uri is None:
            assert self._cached is not None
            return self._cached
        age = self._clock() - self._fetched_at
        stale = age > JWKS_CACHE_TTL_S or (force_refresh and age > JWKS_MIN_REFRESH_S)
        if self._cached is None or stale:
            await self._refresh()
        assert self._cached is not None
        return self._cached

    async def _refresh(self) -> None:
        try:
            resp = await self._client.get(self._uri, timeout=5.0)  # type: ignore[arg-type]
            resp.raise_for_status()
            json.loads(resp.text)
        except (httpx.HTTPError, ValueError):
            if self._cached is None:
                raise
            return  # keep serving the stale copy
        self._cached = resp.text
        self._fetched_at = self._clock()


def parse_authorization(header: str | None) -> tuple[str, str] | None:
    """Split `Bearer <t>` / `DPoP <t>` into (scheme lowercased, token); proof checked in dpop.py."""
    if not header:
        return None
    scheme, _, token = header.strip().partition(" ")
    if scheme.lower() not in ("bearer", "dpop") or not token.strip() or " " in token.strip():
        return None
    return scheme.lower(), token.strip()


class TokenVerifier:
    def __init__(self, cfg: GatewayConfig, jwks: AsJwksProvider, clock: Callable[[], float]) -> None:
        self._cfg = cfg
        self._auth = cfg.authorization
        self._jwks = jwks
        self._clock = clock

    def _fail(self, message: str) -> errors.AciError:
        return errors.token_invalid(message, self._cfg.resource_metadata_url)

    async def verify(self, authorization: str | None) -> UserContext:
        parsed = parse_authorization(authorization)
        if parsed is None:
            raise self._fail("missing or malformed Authorization header")
        scheme, token = parsed
        header_json, payload = await self._verify_signature(token)
        header = json.loads(header_json)
        if str(header.get("typ", "")).lower() not in ACCEPTED_TYP:
            raise self._fail("token typ must be at+jwt")
        try:
            claims = json.loads(payload)
        except ValueError as exc:
            raise self._fail("token payload is not JSON") from exc
        if not isinstance(claims, dict):
            raise self._fail("token payload is not a JSON object")
        self._check_claims(claims)
        return self._to_context(claims, token, scheme)

    async def _verify_signature(self, token: str) -> tuple[str, bytes]:
        algs = list(self._auth.algs)
        try:
            jwks = await self._jwks.get()
            try:
                return agentgw_core.jws_verify(token, jwks, algs)
            except agentgw_core.AciCoreError as exc:
                if exc.code != "jws_unknown_key":
                    raise
                jwks = await self._jwks.get(force_refresh=True)  # key rotation
                return agentgw_core.jws_verify(token, jwks, algs)
        except agentgw_core.AciCoreError as exc:
            raise self._fail(f"token signature invalid ({exc.code})") from exc
        except (httpx.HTTPError, ValueError) as exc:
            raise self._fail("authorization server keys unavailable") from exc

    def _check_claims(self, claims: dict[str, Any]) -> None:
        now = self._clock()
        leeway = self._auth.leeway_s
        if claims.get("iss") != self._auth.issuer:
            raise self._fail("token issuer mismatch")
        aud = claims.get("aud")
        audiences = aud if isinstance(aud, list) else [aud]
        if self._cfg.resource not in audiences:
            raise self._fail("token audience mismatch")
        exp = claims.get("exp")
        if not isinstance(exp, int | float) or now > exp + leeway:
            raise self._fail("token expired")
        nbf = claims.get("nbf")
        if isinstance(nbf, int | float) and now + leeway < nbf:
            raise self._fail("token not yet valid")
        if not isinstance(claims.get("sub"), str) or not claims["sub"]:
            raise self._fail("token has no subject")
        if not isinstance(claims.get("scope", ""), str):
            raise self._fail("token scope must be a space-separated string")

    @staticmethod
    def _to_context(claims: dict[str, Any], token: str, scheme: str) -> UserContext:
        act = claims.get("act")
        cnf = claims.get("cnf")
        jkt = cnf.get("jkt") if isinstance(cnf, dict) else None
        return UserContext(
            sub=claims["sub"],
            scopes=frozenset(claims.get("scope", "").split()),
            act=act if isinstance(act, dict) else None,
            jti=claims.get("jti"),
            client_id=claims.get("client_id"),
            claims=claims,
            token=token,
            scheme=scheme,
            cnf_jkt=jkt if isinstance(jkt, str) and jkt else None,
            exp=float(claims["exp"]),
        )
