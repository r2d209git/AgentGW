"""Editable (hot-reloadable) config sections: shape, merge into the raw YAML, redaction, diff.

The editable document mirrors gateway.yaml except that `authorization.scopes` is exposed as a
top-level `scopes` section. A submission may contain any subset of the sections; a section that
is present replaces the current one (so deleting a tool = sending `tools` without it). Anything
outside EditableConfig (listeners, upstream, state, keys, plugins, paths) is restart-only and
rejected by `extra="forbid"`.
"""

from __future__ import annotations

import copy
import difflib
import re
from typing import Any

from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

import yaml
from pydantic import BaseModel, ConfigDict, Field

from aci_gateway.config import (
    GatewayConfig,
    IdempotencyConfig,
    LimitsConfig,
    ScopeInfo,
    ToolConfig,
)
from aci_gateway.directory_sig import DirectoryConfig

REDACTED = "***"
_SECRET_KEY = re.compile(r"secret|password|passwd|token|private|credential|sha256|redis_url",
                         re.IGNORECASE)
_SECRET_PARAM = re.compile(r"token|key|secret|password|passwd|sig|auth", re.IGNORECASE)  # A7


class _Edit(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")


class ServiceEdit(_Edit):
    """A9: display fields only; `operator` anchors RAR merchant checks and is restart-only."""

    name: str | None = None
    terms: str | None = None


class CibaEdit(_Edit):
    max_per_minute: int | None = Field(default=None, gt=0)
    poll_interval_s: float | None = Field(default=None, gt=0)
    timeout_s: float | None = Field(default=None, gt=0)


class AuthorizationEdit(_Edit):
    require_dpop: bool | None = None
    rar_usage_ttl_s: int | None = Field(default=None, gt=0)
    ciba: CibaEdit | None = None


class MeteringEdit(_Edit):
    billable_http_status: tuple[int, ...] | None = None


class AgentsEdit(_Edit):
    allowed_directories: tuple[str, ...] | None = None


class EditableConfig(_Edit):
    """Schema of the editable sections (drives /admin/api/config/schema and validation)."""

    service: ServiceEdit | None = None
    tools: dict[str, ToolConfig] | None = None
    scopes: dict[str, ScopeInfo] | None = None
    methods: dict[str, str] | None = None
    authorization: AuthorizationEdit | None = None
    idempotency: IdempotencyConfig | None = None
    limits: LimitsConfig | None = None
    directory: DirectoryConfig | None = None
    metering: MeteringEdit | None = None
    agents: AgentsEdit | None = None


EDITABLE_SECTIONS: tuple[str, ...] = tuple(EditableConfig.model_fields)
_WHOLE = ("tools", "methods", "idempotency", "limits", "directory")
_NESTED = ("service", "authorization", "metering", "agents")


def editable_schema() -> dict[str, Any]:
    return EditableConfig.model_json_schema()


def editable_view(cfg: GatewayConfig) -> dict[str, Any]:
    """Current effective values of every editable section (defaults filled in)."""
    full = cfg.model_dump(mode="json")
    auth = full["authorization"]
    ciba = auth.get("ciba")
    return {
        **{name: full[name] for name in _WHOLE},
        "service": {k: full["service"][k] for k in ServiceEdit.model_fields},
        "scopes": auth["scopes"],
        "authorization": {
            "require_dpop": auth["require_dpop"],
            "rar_usage_ttl_s": auth["rar_usage_ttl_s"],
            "ciba": None if ciba is None else {k: ciba[k] for k in CibaEdit.model_fields},
        },
        "metering": {"billable_http_status": full["metering"]["billable_http_status"]},
        "agents": {"allowed_directories": full["agents"]["allowed_directories"]},
    }


def merge_edit(raw: dict[str, Any], edit: dict[str, Any]) -> dict[str, Any]:
    """New raw config dict: `edit` (already checked against EditableConfig) merged into `raw`."""
    out = copy.deepcopy(raw)
    for name in _WHOLE:
        if name in edit:
            _set(out, (name,), edit[name])
    if "scopes" in edit:
        _set(out, ("authorization", "scopes"), edit["scopes"])
    for name in _NESTED:
        section = edit.get(name)
        if isinstance(section, dict):
            _merge_leaves(out, (name,), section)
    return out


def _merge_leaves(out: dict[str, Any], base: tuple[str, ...], section: dict[str, Any]) -> None:
    for key, value in section.items():
        if isinstance(value, dict):  # authorization.ciba: merge leaves into the existing block
            if not isinstance(_get(out, (*base, key)), dict):
                raise ValueError(f"{'.'.join((*base, key))} is not configured; it is restart-only")
            _merge_leaves(out, (*base, key), value)
        elif value is None and len(base) > 1:
            _set(out, (*base, key), None)
        elif value is not None:
            _set(out, (*base, key), value)


def _get(doc: Any, path: tuple[str, ...]) -> Any:
    for key in path:
        if not isinstance(doc, dict):
            return None
        doc = doc.get(key)
    return doc


def _set(doc: dict[str, Any], path: tuple[str, ...], value: Any) -> None:
    for key in path[:-1]:
        nxt = doc.get(key)
        if not isinstance(nxt, dict):
            nxt = {}
            doc[key] = nxt
        doc = nxt
    if value is None:
        doc.pop(path[-1], None)  # null = back to the default
    else:
        doc[path[-1]] = copy.deepcopy(value)


def redact(value: Any, _key: str = "") -> Any:
    """Copy with secret-looking values replaced by '***' (keys, tokens, passwords, redis URLs)
    and, in any URL-valued string, userinfo and credential-like query parameters (A7)."""
    if isinstance(value, dict):
        return {k: redact(v, str(k)) for k, v in value.items()}
    if isinstance(value, list | tuple):
        return [REDACTED if _SECRET_KEY.search(_key) else redact(v, _key) for v in value]
    if _key and _SECRET_KEY.search(_key) and value not in (None, ""):
        return REDACTED
    if isinstance(value, str) and "://" in value:
        return redact_url(value)
    return value


def redact_url(url: str) -> str:
    try:
        parts = urlsplit(url)
        host = parts.hostname
        port = parts.port
    except ValueError:
        return REDACTED  # unparsable URL-looking value: do not risk echoing it
    if not parts.scheme or host is None:
        return url
    netloc = host if ":" not in host else f"[{host}]"
    if port is not None:
        netloc = f"{netloc}:{port}"
    if parts.username is not None or parts.password is not None:
        netloc = f"{REDACTED}@{netloc}"
    query = parts.query
    if query:
        pairs = parse_qsl(query, keep_blank_values=True)
        query = urlencode([(k, REDACTED if _SECRET_PARAM.search(k) else v) for k, v in pairs],
                          safe="*")
    return urlunsplit((parts.scheme, netloc, parts.path, query, parts.fragment))


def to_yaml(doc: Any) -> str:
    return yaml.safe_dump(doc, sort_keys=False, allow_unicode=True, default_flow_style=False)


def unified_diff(before: dict[str, Any], after: dict[str, Any], *, label: str = "config") -> str:
    a = to_yaml(redact(before)).splitlines(keepends=True)
    b = to_yaml(redact(after)).splitlines(keepends=True)
    return "".join(difflib.unified_diff(a, b, fromfile=f"{label} (current)",
                                        tofile=f"{label} (proposed)"))


def directory_url_errors(cfg: GatewayConfig) -> list[dict[str, str]]:
    """Contract: directory URLs must be https unless dev.allow_private_ips."""
    if cfg.dev.allow_private_ips:
        return []
    return [{"path": f"agents.allowed_directories.{i}", "message": "directory URL must be https"}
            for i, url in enumerate(cfg.agents.allowed_directories)
            if not url.lower().startswith("https://")]


def change_warnings(old: GatewayConfig, new: GatewayConfig) -> list[str]:
    warnings = [f"tool {name!r} will be removed" for name in old.tools if name not in new.tools]
    warnings += [f"scope {name!r} will be removed"
                 for name in old.authorization.scopes if name not in new.authorization.scopes]
    if old.authorization.require_dpop and not new.authorization.require_dpop:
        warnings.append("require_dpop is being turned off")
    if old.directory.require_signed_response and not new.directory.require_signed_response:
        warnings.append("directory.require_signed_response is being turned off")
    return warnings


RATE_RAISE_FACTOR = 10


def security_warnings(old: GatewayConfig, new: GatewayConfig) -> list[str]:
    """A4/A9: changes that weaken a security control; apply/rollback need explicit confirmation."""
    out: list[str] = []
    flags = (("authorization.require_dpop", old.authorization.require_dpop,
              new.authorization.require_dpop),
             ("directory.require_signed_response", old.directory.require_signed_response,
              new.directory.require_signed_response),
             ("agents.registered_only", old.agents.registered_only, new.agents.registered_only))
    out += [f"{name} turned off" for name, was, now in flags if was and not now]
    for name, scope in old.authorization.scopes.items():
        after = new.authorization.scopes.get(name)
        if scope.step_up is not None and after is not None and after.step_up is None:
            out.append(f"scope {name!r} loses step_up {scope.step_up!r}")
    out += _tool_downgrades(old, new)
    out += _limit_raises(old, new)
    added = sorted(set(new.agents.allowed_directories) - set(old.agents.allowed_directories))
    out += [f"new allowed agent directory {url}" for url in added]
    return out


def _tool_downgrades(old: GatewayConfig, new: GatewayConfig) -> list[str]:
    out: list[str] = []
    for name, tool in old.tools.items():
        after = new.tools.get(name)
        if after is None:
            continue
        if tool.mutating and not after.mutating:
            out.append(f"tool {name!r} is no longer mutating")
        if tool.amount is not None and after.amount is None:
            out.append(f"tool {name!r} loses its amount (RAR limit) binding")
        if after.approval_message != tool.approval_message:
            out.append(f"tool {name!r} approval_message changed (shown on the user's device)")
    return out


def _limit_raises(old: GatewayConfig, new: GatewayConfig) -> list[str]:
    pairs = [("limits.rpm_per_agent", old.limits.rpm_per_agent, new.limits.rpm_per_agent),
             ("limits.rpm_per_user", old.limits.rpm_per_user, new.limits.rpm_per_user),
             ("idempotency.max_keys_per_user", old.idempotency.max_keys_per_user,
              new.idempotency.max_keys_per_user)]
    if old.authorization.ciba and new.authorization.ciba:
        pairs.append(("authorization.ciba.max_per_minute", old.authorization.ciba.max_per_minute,
                      new.authorization.ciba.max_per_minute))
    return [f"{name} raised more than {RATE_RAISE_FACTOR}x ({was} -> {now})"
            for name, was, now in pairs if now > was * RATE_RAISE_FACTOR]
