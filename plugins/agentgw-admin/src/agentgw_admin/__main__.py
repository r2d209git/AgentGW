"""`python -m agentgw_admin token --name NAME --role viewer|editor`

Prints a new random admin token ONCE together with the gateway.yaml line holding its SHA-256
digest. Only the digest goes into config; the token itself is never stored.
"""

from __future__ import annotations

import argparse
import json
import secrets
import sys

from pydantic import ValidationError

from agentgw_admin.auth import token_digest
from agentgw_admin.config import TokenEntry

TOKEN_BYTES = 32


def new_token() -> tuple[str, str]:
    token = "agentgw_adm_" + secrets.token_urlsafe(TOKEN_BYTES)
    return token, token_digest(token)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="agentgw_admin", description="AgentGW admin console tools")
    sub = parser.add_subparsers(dest="command", required=True)
    tok = sub.add_parser("token", help="create an admin bearer token")
    tok.add_argument("--name", required=True, help="token name shown in logs and the audit trail")
    tok.add_argument("--role", choices=("viewer", "editor"), default="viewer")
    args = parser.parse_args(argv)
    token, digest = new_token()
    try:
        entry = TokenEntry(name=args.name, role=args.role, sha256=digest)
    except ValidationError:
        parser.error("--name must be 1-64 characters of A-Z a-z 0-9 . _ @ -")
    line = json.dumps({"name": entry.name, "role": entry.role, "sha256": entry.sha256})
    out = sys.stdout
    out.write(f"token (shown once; store it in a password manager):\n  {token}\n\n")
    out.write("add under plugins.admin.tokens in gateway.yaml:\n")
    out.write(f"    - {line}\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
