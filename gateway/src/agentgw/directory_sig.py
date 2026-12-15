"""Signed key directory responses (Phase 3, draft-meunier-http-message-signatures-directory).

Only keys whose directory-response signature verifies (proof of possession) are kept.
"""

from __future__ import annotations

import json
import re
from collections.abc import Mapping
from urllib.parse import urlsplit

import agentgw_core
from pydantic import BaseModel, ConfigDict, Field

MAX_SIGNATURE_VALIDITY_CEILING_S = 7 * 86400
_MEMBER_RE = re.compile(r'keyid="([^"]+)"|expires=(\d+)')


class DirectoryConfig(BaseModel):
    """`directory:` section of gateway.yaml."""

    model_config = ConfigDict(frozen=True, extra="forbid")
    require_signed_response: bool = True
    max_signature_validity_s: int = Field(default=86400, gt=0, le=MAX_SIGNATURE_VALIDITY_CEILING_S)


class UnsignedDirectory(ValueError):
    """No key in the directory carries a valid directory signature (logged as unsigned_directory)."""


def authority_of(url: str) -> str:
    """Lowercase host[:port], port omitted when it is the scheme default (IPv6 bracketed)."""
    parts = urlsplit(url)
    host = (parts.hostname or "").lower()
    if ":" in host:
        host = f"[{host}]"
    default = 443 if parts.scheme == "https" else 80
    return host if parts.port in (None, default) else f"{host}:{parts.port}"


def _min_expires(signature_input: str, keyids: set[str]) -> int | None:
    """Smallest `expires` among Signature-Input members whose keyid verified."""
    best: int | None = None
    for member in signature_input.split(","):
        keyid, expires = None, None
        for kid, exp in _MEMBER_RE.findall(member):
            keyid = kid or keyid
            expires = int(exp) if exp else expires
        if keyid in keyids and expires is not None:
            best = expires if best is None else min(best, expires)
    return best


def verify_signed_jwks(
    url: str, jwks_json: str, headers: Mapping[str, str], now: int, cfg: DirectoryConfig
) -> tuple[str, int | None]:
    """Return (JWKS with only verified keys, seconds until the earliest verified signature expires)."""
    sig_input, sig = headers.get("signature-input"), headers.get("signature")
    if not sig_input or not sig:
        raise UnsignedDirectory("directory response has no Signature-Input/Signature")
    try:
        verified = set(agentgw_core.verify_directory_signatures(
            authority_of(url), sig_input, sig, jwks_json, now, cfg.max_signature_validity_s
        ))
    except agentgw_core.AciCoreError as exc:
        raise UnsignedDirectory(
            f"directory signature error: {getattr(exc, 'code', exc)}"
        ) from exc
    keys = [k for k in json.loads(jwks_json)["keys"]
            if agentgw_core.jwk_thumbprint(json.dumps(k)) in verified]
    if not keys:
        raise UnsignedDirectory("no directory key has a valid signature")
    expires = _min_expires(sig_input, verified)
    ttl_cap = None if expires is None else max(expires - now, 1)
    return json.dumps({"keys": keys}, separators=(",", ":")), ttl_cap
