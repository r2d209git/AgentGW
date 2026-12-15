"""DEV-ONLY token minter: stands in for the service's OAuth 2.1 authorization server.

Signs an RFC 9068 JWT access token (typ at+jwt, EdDSA) with keys/as.jwk.json.
In production the user completes authorization code + PKCE at the real AS instead.

Phase 2: tokens can be DPoP-bound (cnf.jkt, RFC 9449) and carry RAR authorization_details
(RFC 9396) limiting what the agent may spend.

Usage: python mint_token.py [--sub user-8f2c] [--scope "aci:read aci:purchase"] [--ttl 3600]
"""

from __future__ import annotations

import argparse
import json
import time
import uuid
from pathlib import Path
from typing import Any

import agentgw_core

HERE = Path(__file__).resolve().parent
ISSUER = "https://dev-as.restaurant.example"  # must match gateway.yaml authorization.issuer
RESOURCE = "http://127.0.0.1:8000/mcp"  # must match gateway.yaml public_base_url + mcp_path
DEFAULT_SCOPE = "aci:read aci:purchase aci:cancel"
AGENT_ACTOR = "agent:demo@127.0.0.1"
MERCHANT = "restaurant.example"  # must match gateway.yaml service.operator
DEFAULT_RAR: list[dict[str, Any]] = [{
    "type": "aci_purchase", "actions": ["pay_deposit"], "merchant": MERCHANT,
    "max_amount": {"currency": "KRW", "value": 50000}, "max_uses": 3,
}]


def mint_token(
    sub: str = "user-8f2c", scope: str = DEFAULT_SCOPE, ttl_s: int = 3600,
    resource: str = RESOURCE, actor: str | None = AGENT_ACTOR, cnf_jkt: str | None = None,
    authorization_details: list[dict[str, Any]] | None = None, grant_id: str | None = None,
    client_id: str = "https://agent.example/client-metadata.json",
) -> str:
    now = int(time.time())
    claims: dict[str, Any] = {
        "iss": ISSUER, "aud": resource, "sub": sub, "scope": scope,
        "client_id": client_id,
        "iat": now, "nbf": now, "exp": now + ttl_s, "jti": uuid.uuid4().hex,
    }
    if actor:
        claims["act"] = {"sub": actor}
    if cnf_jkt:
        claims["cnf"] = {"jkt": cnf_jkt}
    if grant_id:  # the AS grant this token was issued under (RAR usage survives refresh)
        claims["grant_id"] = grant_id
    if authorization_details is not None:
        claims["authorization_details"] = authorization_details
    as_key = (HERE / "keys" / "as.jwk.json").read_text(encoding="utf-8")
    return agentgw_core.jws_sign(json.dumps(claims).encode("utf-8"), as_key, "at+jwt")


def main() -> None:
    parser = argparse.ArgumentParser(description="Mint a dev access token")
    parser.add_argument("--sub", default="user-8f2c")
    parser.add_argument("--scope", default=DEFAULT_SCOPE)
    parser.add_argument("--ttl", type=int, default=3600)
    parser.add_argument("--jkt", help="bind the token to this DPoP key thumbprint")
    parser.add_argument("--rar", action="store_true", help="add the default purchase limit")
    args = parser.parse_args()
    print(mint_token(args.sub, args.scope, args.ttl, cnf_jkt=args.jkt,
                     authorization_details=DEFAULT_RAR if args.rar else None))


if __name__ == "__main__":
    main()
