"""Config version history (YAML copies) and the hash-chained config audit trail.

Layout under `config_history.dir`:
  <sha>.yaml   full raw gateway.yaml of that version
  index.json   [{sha, ts, author, comment}] oldest first, pruned to `keep` entries
  audit.db     sqlite table config_audit (append-only, each row hashes the previous row and
               carries an Ed25519 JWS over its hash made with the receipt signing key, A3)
  audit-head.json  {id, hash} of the last row (truncation check; also exported as a metric and
               in every config_change event so it can be compared with an external copy)
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import sqlite3
import tempfile
import threading
from pathlib import Path
from typing import Any

import agentgw_core

GENESIS_HASH = "0" * 64
_SHA_RE = re.compile(r"^[0-9a-f]{64}$")
_AUDIT_FIELDS = ("id", "ts", "author", "action", "before_sha", "after_sha", "comment",
                 "prev_hash", "hash", "security_ack", "sig")
_HASHED = _AUDIT_FIELDS[:8]  # + security_ack when present (keeps pre-A3 rows verifiable)
AUDIT_JWS_TYP = "aci-config-audit+jws"
_SCHEMA = """
CREATE TABLE IF NOT EXISTS config_audit (
  id INTEGER PRIMARY KEY, ts REAL NOT NULL, author TEXT NOT NULL, action TEXT NOT NULL,
  before_sha TEXT, after_sha TEXT NOT NULL, comment TEXT NOT NULL,
  prev_hash TEXT NOT NULL, hash TEXT NOT NULL, security_ack TEXT, sig TEXT
);
"""
_MIGRATIONS = (("security_ack", "ALTER TABLE config_audit ADD COLUMN security_ack TEXT"),
               ("sig", "ALTER TABLE config_audit ADD COLUMN sig TEXT"))


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def atomic_write(path: Path, data: bytes) -> None:
    """temp file in the same directory -> fsync -> rename -> fsync the directory."""
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=f".{path.name}.", dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        if path.exists():
            os.chmod(tmp, path.stat().st_mode & 0o777)
        os.replace(tmp, path)
    except BaseException:
        Path(tmp).unlink(missing_ok=True)
        raise
    dir_fd = os.open(path.parent, os.O_RDONLY)
    try:
        os.fsync(dir_fd)
    finally:
        os.close(dir_fd)


def valid_sha(sha: str) -> bool:
    return bool(_SHA_RE.match(sha))


class ConfigHistory:
    """Keeps the last `keep` versions as YAML files plus a JSON index."""

    def __init__(self, directory: Path, keep: int) -> None:
        self._dir = directory
        self._keep = keep
        self._index = directory / "index.json"

    def entries(self) -> list[dict[str, Any]]:
        """Versions, newest first."""
        try:
            data = json.loads(self._index.read_text(encoding="utf-8"))
        except FileNotFoundError:
            return []
        return list(reversed(data)) if isinstance(data, list) else []

    def has(self, sha: str) -> bool:
        return valid_sha(sha) and (self._dir / f"{sha}.yaml").is_file()

    def read(self, sha: str) -> bytes:
        if not valid_sha(sha):
            raise KeyError(sha)
        try:
            return (self._dir / f"{sha}.yaml").read_bytes()
        except FileNotFoundError:
            raise KeyError(sha) from None

    def record(self, sha: str, data: bytes, *, ts: float, author: str, comment: str) -> None:
        atomic_write(self._dir / f"{sha}.yaml", data)
        entries = [e for e in reversed(self.entries()) if e.get("sha") != sha]
        entries.append({"sha": sha, "ts": ts, "author": author, "comment": comment})
        dropped, kept = entries[:-self._keep], entries[-self._keep:]
        atomic_write(self._index, json.dumps(kept, ensure_ascii=False, indent=1).encode())
        kept_shas = {e["sha"] for e in kept}
        for entry in dropped:
            if entry["sha"] not in kept_shas and valid_sha(entry["sha"]):
                (self._dir / f"{entry['sha']}.yaml").unlink(missing_ok=True)


def _row_hash(row: dict[str, Any]) -> str:
    body = [row[k] for k in _HASHED]
    if row.get("security_ack") is not None:
        body.append(row["security_ack"])
    return sha256_hex(json.dumps(body, ensure_ascii=False, separators=(",", ":")).encode())


class AuditSigner:
    """Signs audit row hashes with the receipt key (kid = the key's JWK thumbprint)."""

    def __init__(self, private_jwk_json: str) -> None:
        public = json.loads(agentgw_core.public_jwk(private_jwk_json))
        public.pop("kid", None)
        self.kid = agentgw_core.jwk_thumbprint(json.dumps(public))
        private = {**json.loads(private_jwk_json), "kid": self.kid}
        self._key = json.dumps(private)
        self._jwks = json.dumps({"keys": [{**public, "kid": self.kid}]})

    def sign(self, row_hash: str) -> str:
        return agentgw_core.jws_sign(row_hash.encode(), self._key, AUDIT_JWS_TYP)

    def verify(self, sig: str | None, row_hash: str) -> bool:
        if not sig:
            return False
        try:
            header, payload = agentgw_core.jws_verify(sig, self._jwks, ["EdDSA"])
        except Exception:  # noqa: BLE001 - any verification failure is "bad signature"
            return False
        return payload == row_hash.encode() and json.loads(header).get("typ") == AUDIT_JWS_TYP


class AuditLog:
    """Append-only, hash-chained audit rows in sqlite."""

    def __init__(self, path: Path, signer: AuditSigner | None = None) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(str(path), check_same_thread=False, isolation_level=None)
        self._lock = threading.Lock()
        self._signer = signer
        self._head_path = path.with_name("audit-head.json")
        with self._lock:
            self._conn.executescript(_SCHEMA)
            cols = {r[1] for r in self._conn.execute("PRAGMA table_info(config_audit)")}
            for col, ddl in _MIGRATIONS:
                if col not in cols:
                    self._conn.execute(ddl)

    def append(self, *, ts: float, author: str, action: str, before_sha: str | None,
               after_sha: str, comment: str,
               security_ack: list[str] | None = None) -> dict[str, Any]:
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                last = self._conn.execute(
                    "SELECT id, hash FROM config_audit ORDER BY id DESC LIMIT 1").fetchone()
                row: dict[str, Any] = {
                    "id": (last[0] + 1) if last else 1, "ts": ts, "author": author,
                    "action": action, "before_sha": before_sha, "after_sha": after_sha,
                    "comment": comment, "prev_hash": last[1] if last else GENESIS_HASH,
                    "security_ack": json.dumps(security_ack, ensure_ascii=False)
                    if security_ack else None}
                row["hash"] = _row_hash(row)
                row["sig"] = self._signer.sign(row["hash"]) if self._signer else None
                self._conn.execute(
                    f"INSERT INTO config_audit ({','.join(_AUDIT_FIELDS)}) "
                    f"VALUES ({','.join('?' * len(_AUDIT_FIELDS))})",
                    [row[k] for k in _AUDIT_FIELDS])
            except BaseException:
                self._conn.execute("ROLLBACK")
                raise
            self._conn.execute("COMMIT")
            atomic_write(self._head_path, json.dumps(
                {"id": row["id"], "hash": row["hash"]}).encode())
        return row

    def head(self) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT id, hash FROM config_audit ORDER BY id DESC LIMIT 1").fetchone()
        return {"id": row[0], "hash": row[1]} if row else None

    def page(self, cursor: int | None = None, limit: int = 50) -> dict[str, Any]:
        """Rows newest first; `cursor` = id to continue below."""
        limit = max(1, min(limit, 500))
        with self._lock:
            rows = self._conn.execute(
                f"SELECT {','.join(_AUDIT_FIELDS)} FROM config_audit WHERE id < ? "
                "ORDER BY id DESC LIMIT ?",
                (cursor if cursor is not None else 2**62, limit + 1)).fetchall()
        items = [_public_row(dict(zip(_AUDIT_FIELDS, r, strict=True))) for r in rows[:limit]]
        nxt = items[-1]["id"] if len(rows) > limit else None
        return {"items": items, "next_cursor": nxt}

    def verify(self, expected_head: dict[str, Any] | None = None) -> dict[str, Any]:
        """Re-hash every row, check the chain links and signatures, then the head against
        audit-head.json and an optional externally kept `expected_head` {id, hash}.

        Rows written before audit signing existed are accepted only as one leading run
        ('legacy_unsigned': chain-checked, reported as a warning); an unsigned row after the
        first signed row fails. Old rows are never re-signed (that would erase tamper evidence).
        """
        with self._lock:
            rows = [dict(zip(_AUDIT_FIELDS, r, strict=True)) for r in self._conn.execute(
                f"SELECT {','.join(_AUDIT_FIELDS)} FROM config_audit ORDER BY id").fetchall()]
        head = {"id": rows[-1]["id"], "hash": rows[-1]["hash"]} if rows else None
        walk = _ChainWalk(self._signer)
        for row in rows:
            reason = walk.step(row)
            if reason:
                return walk.result(head, {"id": row["id"], "reason": reason})
        for recorded in (self._stored_head(), expected_head):
            reason = _head_problem(recorded, head)
            if reason:
                return walk.result(head, {"id": recorded["id"] if recorded else 0,
                                          "reason": reason})
        return walk.result(head, None)

    def _stored_head(self) -> dict[str, Any] | None:
        try:
            data = json.loads(self._head_path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return None
        return data if isinstance(data, dict) else None

    def close(self) -> None:
        with self._lock:
            self._conn.close()


def _public_row(row: dict[str, Any]) -> dict[str, Any]:
    """security_ack is stored as JSON text (hashed as such); expose it as a list."""
    ack = row.get("security_ack")
    return {**row, "security_ack": json.loads(ack) if ack else []}


class _ChainWalk:
    """Per-row checks for AuditLog.verify: chain link, hash, signature, legacy prefix."""

    def __init__(self, signer: AuditSigner | None) -> None:
        self._signer = signer
        self._prev = GENESIS_HASH
        self._seen_signed = False
        self.checked = 0
        self.legacy = 0

    def step(self, row: dict[str, Any]) -> str | None:
        if row["prev_hash"] != self._prev:
            return "prev_hash mismatch"
        if _row_hash(row) != row["hash"]:
            return "hash mismatch"
        reason = self._signature_problem(row) if self._signer is not None else None
        if reason:
            return reason
        self._prev = row["hash"]
        self.checked += 1
        return None

    def _signature_problem(self, row: dict[str, Any]) -> str | None:
        assert self._signer is not None
        if not row["sig"]:
            if self._seen_signed:
                return "unsigned row after signed rows"
            self.legacy += 1
            return None
        if not self._signer.verify(row["sig"], row["hash"]):
            return "signature invalid"
        self._seen_signed = True
        return None

    def result(self, head: dict[str, Any] | None,
               first_bad: dict[str, Any] | None) -> dict[str, Any]:
        warnings = ([f"{self.legacy} legacy unsigned row(s) before audit signing; only their "
                     "hash chain was verified"] if self.legacy else [])
        return {"ok": first_bad is None, "checked": self.checked, "first_bad": first_bad,
                "head": head, "legacy_unsigned": self.legacy, "warnings": warnings}


def _head_problem(recorded: dict[str, Any] | None, head: dict[str, Any] | None) -> str | None:
    """A head recorded elsewhere must still be the last row: otherwise rows were removed."""
    if recorded is None:
        return None
    if head is None or recorded.get("id") != head["id"] or recorded.get("hash") != head["hash"]:
        return "chain head mismatch (rows removed or rewritten)"
    return None
