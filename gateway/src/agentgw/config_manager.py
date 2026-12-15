"""ConfigManager: validate / diff / atomic write / hot swap / history / hash-chained audit.

Apply order (contract): build the new immutable GatewayConfig from the edited sections -> full
validation -> build derived objects (`prepare`, no side effects) -> write YAML atomically + copy
to history -> swap the snapshot (in-flight requests keep theirs) -> audit row + config_change
event. Any failure before the swap leaves the running config untouched. One apply at a time
(asyncio lock) plus an If-Match optimistic check on the version sha.
"""

from __future__ import annotations

import asyncio
import inspect
import logging
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml
from pydantic import ValidationError

from agentgw.config import LOCAL_KEYS, GatewayConfig, read_config_source
from agentgw.config_edit import (
    EDITABLE_SECTIONS,
    EditableConfig,
    change_warnings,
    directory_url_errors,
    editable_schema,
    editable_view,
    merge_edit,
    redact,
    security_warnings,
    to_yaml,
    unified_diff,
)
from agentgw.config_history import (
    AuditLog,
    AuditSigner,
    ConfigHistory,
    atomic_write,
    sha256_hex,
)

Prepare = Callable[[GatewayConfig], Callable[[], None]]  # build derived objects -> commit()
log = logging.getLogger("agentgw.config_manager")


class ConfigError(Exception):
    status = 400
    code = "agentgw_config_error"


class StaleConfig(ConfigError):
    status = 412
    code = "agentgw_config_stale"


class ReadOnlyConfig(ConfigError):
    status = 409
    code = "agentgw_config_read_only"


class UnknownVersion(ConfigError):
    status = 404
    code = "agentgw_config_unknown_version"


class ConfirmRequired(ConfigError):
    """A4: the change weakens a security control and was not explicitly confirmed."""

    status = 409
    code = "agentgw_config_confirm_required"

    def __init__(self, warnings: list[str]) -> None:
        super().__init__("this change weakens security controls; resend with "
                         "confirm_security_downgrade: true to apply it")
        self.security_warnings = warnings


class InvalidConfig(ConfigError):
    status = 422
    code = "agentgw_config_invalid"

    def __init__(self, result: ValidationResult) -> None:
        super().__init__("configuration is invalid")
        self.result = result


@dataclass(frozen=True)
class ConfigSnapshot:
    config: GatewayConfig
    version_sha: str
    loaded_at: float
    source_path: str | None


@dataclass(frozen=True)
class ValidationResult:
    ok: bool
    errors: list[dict[str, str]]
    diff: str = ""
    warnings: list[str] = field(default_factory=list)
    config: GatewayConfig | None = None
    raw: dict[str, Any] | None = None
    security_warnings: list[str] = field(default_factory=list)

    def to_json(self) -> dict[str, Any]:
        return {"ok": self.ok, "errors": self.errors, "diff": self.diff,
                "warnings": self.warnings, "security_warnings": self.security_warnings}


def _errors(exc: ValidationError) -> list[dict[str, str]]:
    return [{"path": ".".join(str(p) for p in err["loc"]), "message": err["msg"]}
            for err in exc.errors()]


class ConfigManager:
    def __init__(self, config: GatewayConfig, *, clock: Callable[[], float] = time.time,
                 prepare: Prepare | None = None, observer: Any = None,
                 audit_signer: AuditSigner | None = None) -> None:
        self._clock = clock
        self._prepare = prepare
        self._observer = observer
        self._lock = asyncio.Lock()
        self._raw = self._initial_raw(config)
        self._snapshot = ConfigSnapshot(config, sha256_hex(to_yaml(self._raw).encode()),
                                        clock(), config.source_path)
        hist_dir = config.resolve_path(config.config_history.dir)
        self._history = ConfigHistory(hist_dir, config.config_history.keep)
        self._audit_path = hist_dir / "audit.db"
        self._audit: AuditLog | None = None  # opened lazily: core alone never creates files
        self._signer = audit_signer

    @staticmethod
    def _initial_raw(config: GatewayConfig) -> dict[str, Any]:
        if config.source_path:
            try:
                return read_config_source(config.source_path)
            except (OSError, ValueError, yaml.YAMLError):
                log.warning("config source %s unreadable; using the loaded model",
                            config.source_path)
        return config.model_dump(mode="json", exclude=set(LOCAL_KEYS))

    # -- wiring ---------------------------------------------------------------------------
    def set_prepare(self, prepare: Prepare) -> None:
        self._prepare = prepare

    def set_observer(self, observer: Any) -> None:
        self._observer = observer
        self._notify_config(self._snapshot)

    # -- read -----------------------------------------------------------------------------
    def current(self) -> ConfigSnapshot:
        return self._snapshot

    @property
    def editable_sections(self) -> tuple[str, ...]:
        return EDITABLE_SECTIONS

    @property
    def writable(self) -> bool:
        return self._snapshot.source_path is not None

    def redacted_config(self) -> dict[str, Any]:
        cfg = self._snapshot.config
        return redact(cfg.model_dump(mode="json", exclude=set(LOCAL_KEYS)))

    def editable(self) -> dict[str, Any]:
        return redact(editable_view(self._snapshot.config))

    def schema(self) -> dict[str, Any]:
        return editable_schema()

    def history(self) -> list[dict[str, Any]]:
        return self._history.entries()

    def history_version(self, sha: str) -> dict[str, Any]:
        try:
            raw = yaml.safe_load(self._history.read(sha)) or {}
        except KeyError:
            raise UnknownVersion(f"unknown config version {sha!r}") from None
        return redact(raw)

    def audit(self, cursor: int | None = None, limit: int = 50) -> dict[str, Any]:
        return self._audit_log().page(cursor, limit)

    def verify_audit(self, expected_head: dict[str, Any] | None = None) -> dict[str, Any]:
        return self._audit_log().verify(expected_head)

    def audit_head(self) -> dict[str, Any] | None:
        return self._audit_log().head()

    def _audit_log(self) -> AuditLog:
        if self._audit is None:
            self._audit = AuditLog(self._audit_path, self._signer)
        return self._audit

    # -- validate -------------------------------------------------------------------------
    def validate(self, edit: Any) -> ValidationResult:
        """Check an editable-sections document against the full config rules (no side effects)."""
        if not isinstance(edit, dict):
            return ValidationResult(False, [{"path": "", "message": "config must be an object"}])
        try:
            EditableConfig.model_validate(edit)
            merged = merge_edit(self._raw, edit)
        except ValidationError as exc:
            return ValidationResult(False, _errors(exc))
        except ValueError as exc:
            return ValidationResult(False, [{"path": "", "message": str(exc)}])
        return self._validate_raw(merged)

    def _validate_raw(self, merged: dict[str, Any]) -> ValidationResult:
        old = self._snapshot.config
        local = {"base_dir": old.base_dir, "source_path": old.source_path}
        try:
            new = GatewayConfig.model_validate({**merged, **local})
        except ValidationError as exc:
            return ValidationResult(False, _errors(exc))
        errors = directory_url_errors(new)
        diff = unified_diff(editable_view(old), editable_view(new))
        return ValidationResult(not errors, errors, diff, change_warnings(old, new),
                                None if errors else new, merged, security_warnings(old, new))

    # -- apply / rollback -----------------------------------------------------------------
    async def apply(self, edit: Any, *, author: str, comment: str, if_match: str | None,
                    confirm_security_downgrade: bool = False) -> ConfigSnapshot:
        async with self._lock:
            self._check_writable(if_match)
            return await self._commit(self.validate(edit), author=author, comment=comment,
                                      action="apply", confirmed=confirm_security_downgrade)

    async def rollback(self, sha: str, *, author: str, comment: str, if_match: str | None,
                       confirm_security_downgrade: bool = False) -> ConfigSnapshot:
        """Restore the editable sections of a previous version (restart-only parts stay)."""
        async with self._lock:
            self._check_writable(if_match)
            old = self._snapshot.config
            try:
                target = yaml.safe_load(self._history.read(sha)) or {}
                cfg = GatewayConfig.model_validate(
                    {**target, "base_dir": old.base_dir, "source_path": old.source_path})
            except KeyError:
                raise UnknownVersion(f"unknown config version {sha!r}") from None
            except (ValidationError, yaml.YAMLError) as exc:
                raise ConfigError(f"stored version {sha} no longer validates") from exc
            result = self.validate(editable_view(cfg))
            return await self._commit(result, author=author, comment=comment, action="rollback",
                                      confirmed=confirm_security_downgrade)

    def _check_writable(self, if_match: str | None) -> None:
        if not self.writable:
            raise ReadOnlyConfig("config was not loaded from a file; changes need a restart")
        if if_match is None or if_match.strip().strip('"') != self._snapshot.version_sha:
            raise StaleConfig("config changed since it was read (If-Match mismatch)")

    async def _commit(self, result: ValidationResult, *, author: str, comment: str,
                      action: str, confirmed: bool) -> ConfigSnapshot:
        if not result.ok or result.config is None or result.raw is None:
            raise InvalidConfig(result)
        if result.security_warnings and not confirmed:
            raise ConfirmRequired(result.security_warnings)
        data = to_yaml(result.raw).encode()
        sha = sha256_hex(data)
        before = self._snapshot
        if sha == before.version_sha:
            return before
        commit = self._prepare(result.config) if self._prepare else (lambda: None)
        await asyncio.to_thread(self._write, before, data, sha, author, comment)
        self._raw = result.raw
        self._snapshot = ConfigSnapshot(result.config, sha, self._clock(), before.source_path)
        commit()  # derived objects swap together with the snapshot
        log.info("config %s by %s: %s -> %s", action, author, before.version_sha[:12], sha[:12])
        await self._after_swap(before, action=action, author=author, comment=comment,
                               ack=result.security_warnings)
        return self._snapshot

    def _write(self, before: ConfigSnapshot, data: bytes, sha: str, author: str,
               comment: str) -> None:
        if not self._history.has(before.version_sha):
            self._history.record(before.version_sha, to_yaml(self._raw).encode(),
                                 ts=before.loaded_at, author="system", comment="loaded at startup")
        if before.source_path is None:  # pragma: no cover - guarded by _check_writable
            raise ReadOnlyConfig("no source file")
        atomic_write(Path(before.source_path), data)
        self._history.record(sha, data, ts=self._clock(), author=author, comment=comment)

    async def _after_swap(self, before: ConfigSnapshot, *, action: str, author: str,
                          comment: str, ack: list[str]) -> None:
        after = self._snapshot
        head: dict[str, Any] | None = None
        try:
            row = await asyncio.to_thread(
                self._audit_log().append, ts=after.loaded_at, author=author, action=action,
                before_sha=before.version_sha, after_sha=after.version_sha, comment=comment,
                security_ack=ack or None)
            head = {"id": row["id"], "hash": row["hash"]}
        except Exception:  # noqa: BLE001 - the change is live; never report it as failed
            log.exception("ALARM config_audit_failed: change %s not audited", after.version_sha)
        self._notify_config(after)
        if self._observer is None:
            return
        kwargs: dict[str, Any] = {"author": author, "action": action,
                                  "before_sha": before.version_sha,
                                  "after_sha": after.version_sha, "comment": comment}
        if _accepts(self._observer.config_change, "audit_head"):
            kwargs["audit_head"] = head  # A3: persisted event + metric = external copies
        try:
            self._observer.config_change(**kwargs)
        except Exception:  # noqa: BLE001
            log.exception("config_change event failed")

    def _notify_config(self, snap: ConfigSnapshot) -> None:
        if self._observer is None:
            return
        try:
            self._observer.on_config(snap.config, snap.version_sha)
        except Exception:  # noqa: BLE001 - observability never breaks config handling
            log.exception("observability on_config failed")

    def close(self) -> None:
        if self._audit is not None:
            self._audit.close()
            self._audit = None


def _accepts(fn: Any, name: str) -> bool:
    try:
        params = inspect.signature(fn).parameters
    except (TypeError, ValueError):
        return False
    return name in params or any(p.kind is p.VAR_KEYWORD for p in params.values())
