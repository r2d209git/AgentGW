"""Dependency-free helpers shared by storage and observability (no gateway imports here)."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
import unicodedata
from typing import Any

USER_HASH_CHARS = 32
SALT_BYTES = 32


def user_hash(sub: object, salt: bytes) -> str | None:
    """A8: pseudonymous user id for operator views = first 32 hex of HMAC-SHA256(install_salt,
    sub). Keyed, so guessable subs (emails, phone numbers) cannot be recovered by dictionary.
    Raw user identifiers are never stored by observability."""
    if not isinstance(sub, str) or not sub:
        return None
    digest = hmac.new(salt, sub.encode("utf-8"), hashlib.sha256).hexdigest()
    return digest[:USER_HASH_CHARS]


class UserHasher:
    """`user_hash` bound to one install salt (None -> an ephemeral random salt, never unsalted)."""

    def __init__(self, salt: bytes | None = None) -> None:
        if salt is not None and len(salt) < 16:
            raise ValueError("install salt must be at least 16 bytes")
        self._salt = salt if salt is not None else secrets.token_bytes(SALT_BYTES)

    def __call__(self, sub: object) -> str | None:
        return user_hash(sub, self._salt)


def jws_parts(jws: str) -> tuple[dict[str, Any], dict[str, Any]]:
    """Decode (without verifying) a compact JWS header and payload; {} for anything malformed."""
    return _segment(jws, 0), _segment(jws, 1)


def jws_payload(jws: str) -> dict[str, Any]:
    return _segment(jws, 1)


def _segment(jws: str, index: int) -> dict[str, Any]:
    try:
        part = jws.split(".")[index]
        doc = json.loads(base64.urlsafe_b64decode(part + "=" * (-len(part) % 4)))
    except (IndexError, ValueError):
        return {}
    return doc if isinstance(doc, dict) else {}


def clean_text(value: object, limit: int) -> str:
    """Single-line text without control/format characters, bounded length."""
    text = "".join(" " if unicodedata.category(ch).startswith("C") else ch for ch in str(value))
    return " ".join(text.split())[:limit]
