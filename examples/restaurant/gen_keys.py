"""Generate DEV-ONLY keys for the restaurant demo into ./keys (gitignored).

  agent.jwk.json         demo agent's private signing key (Ed25519)
  agent-directory.json   the agent's public key directory (served by agent_directory.py)
  as.jwk.json            dev authorization server private key (token minter)
  as-public.jwks.json    AS public JWKS (read by the gateway: authorization.jwks_file)
  receipt.jwk.json       gateway receipt signing key (receipts.signing_key_file)
  agent-b*.json          second demo agent (signing key, directory, DPoP key) for run_sim.sh

Usage: python gen_keys.py [--force]
"""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path

import agentgw_core

KEYS_DIR = Path(__file__).resolve().parent / "keys"


def _write(path: Path, text: str, *, private: bool) -> None:
    path.write_text(text + "\n", encoding="utf-8")
    if private:
        os.chmod(path, 0o600)


def _jwks(private_jwk: str) -> str:
    return json.dumps({"keys": [json.loads(agentgw_core.public_jwk(private_jwk))]}, indent=2)


def _second_agent(*, force: bool) -> None:
    """Agent B (simulation): its own signing key, public directory and DPoP key."""
    if (KEYS_DIR / "agent-b.jwk.json").exists() and not force:
        return
    agent_b = agentgw_core.generate_ed25519_jwk()
    _write(KEYS_DIR / "agent-b.jwk.json", agent_b, private=True)
    _write(KEYS_DIR / "agent-b-directory.json", _jwks(agent_b), private=False)
    _write(KEYS_DIR / "agent-b-dpop.jwk.json", agentgw_core.generate_ed25519_jwk(), private=True)


def main() -> None:
    parser = argparse.ArgumentParser(description="Generate dev keys for the restaurant demo")
    parser.add_argument("--force", action="store_true", help="overwrite existing keys")
    args = parser.parse_args()
    KEYS_DIR.mkdir(exist_ok=True)
    dpop_path = KEYS_DIR / "agent-dpop.jwk.json"
    if not dpop_path.exists() or args.force:  # DPoP key (phase 2): separate from signing key
        _write(dpop_path, agentgw_core.generate_ed25519_jwk(), private=True)
    _second_agent(force=args.force)
    if (KEYS_DIR / "agent.jwk.json").exists() and not args.force:
        print(f"keys already exist in {KEYS_DIR} (use --force to regenerate)")
        return
    agent = agentgw_core.generate_ed25519_jwk()  # kid = RFC 7638 thumbprint (= signature keyid)
    as_key = agentgw_core.generate_ed25519_jwk("dev-as-1")
    receipt = agentgw_core.generate_ed25519_jwk("dev-receipt-1")
    _write(KEYS_DIR / "agent.jwk.json", agent, private=True)
    _write(KEYS_DIR / "agent-directory.json", _jwks(agent), private=False)
    _write(KEYS_DIR / "as.jwk.json", as_key, private=True)
    _write(KEYS_DIR / "as-public.jwks.json", _jwks(as_key), private=False)
    _write(KEYS_DIR / "receipt.jwk.json", receipt, private=True)
    print(f"generated dev keys in {KEYS_DIR}")


if __name__ == "__main__":
    main()
