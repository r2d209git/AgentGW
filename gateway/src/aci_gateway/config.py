"""Gateway configuration (gateway.yaml) as frozen pydantic models."""

from __future__ import annotations

import os
import string
from pathlib import Path
from urllib.parse import urlsplit
from typing import Annotated, Any, Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from aci_gateway.directory_sig import DirectoryConfig
from aci_gateway.observability.config import ObservabilityConfig
from aci_gateway.rest_path import check_rest_path
from aci_gateway.schemas import close_input_schema
from aci_gateway.state import DEFAULT_MAX_IDEM_KEYS_PER_OWNER, StateConfig

CONFIG_ENV_VAR = "ACI_GATEWAY_CONFIG"
SUPPORTED_ACI_VERSIONS: tuple[str, ...] = ("0.2",)
HTTP_METHODS = ("GET", "POST", "PUT", "PATCH", "DELETE")
RESERVED_METHODS = frozenset({"initialize", "ping", "tools/list", "tools/call"})
APPROVAL_BUILTINS = frozenset({"service", "tool"})  # see ciba.render_binding_message


class _Frozen(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")


class ServiceConfig(_Frozen):
    name: str
    operator: str
    terms: str | None = None


DEFAULT_MAX_RESPONSE_BYTES = 4 * 1024 * 1024
# Mirrors metering.DEFAULT_BILLABLE_HTTP_STATUS (kept literal here to avoid an import cycle).
DEFAULT_BILLABLE_HTTP_STATUS: tuple[int, ...] = (400, 404, 409, 422)


class RestUpstream(_Frozen):
    type: Literal["rest"]
    base_url: str
    timeout_s: float = Field(default=10.0, gt=0)  # total deadline per upstream call
    max_response_bytes: int = Field(default=DEFAULT_MAX_RESPONSE_BYTES, gt=0)


class McpUpstream(_Frozen):
    type: Literal["mcp"]
    url: str
    timeout_s: float = Field(default=30.0, gt=0)  # total deadline per upstream call
    max_response_bytes: int = Field(default=DEFAULT_MAX_RESPONSE_BYTES, gt=0)


Upstream = Annotated[RestUpstream | McpUpstream, Field(discriminator="type")]


class ScopeInfo(BaseModel):
    """Per-scope policy metadata published in the manifest (extra keys allowed)."""

    model_config = ConfigDict(frozen=True, extra="allow")
    risk: Literal["low", "medium", "high"]
    consent: str | None = None
    step_up: str | None = None


class CibaConfig(_Frozen):
    """OpenID CIBA (poll mode) settings for step-up approval at the authorization server."""

    endpoint: str  # backchannel authentication endpoint
    token_endpoint: str
    client_id: str
    client_auth: Literal["none", "client_secret_basic"] = "none"
    client_secret_env: str | None = None  # env var holding the secret (never in config)
    poll_interval_s: float = Field(default=2.0, gt=0)
    timeout_s: float = Field(default=120.0, gt=0)
    max_per_minute: int = Field(default=5, gt=0)  # P9: approval requests per user per minute

    @model_validator(mode="after")
    def _secret_source(self) -> CibaConfig:
        if self.client_auth == "client_secret_basic" and not self.client_secret_env:
            raise ValueError("ciba.client_secret_env is required for client_secret_basic")
        return self


class AuthorizationConfig(_Frozen):
    authorization_servers: tuple[str, ...]
    issuer: str
    jwks_file: str | None = None
    jwks_uri: str | None = None
    algs: tuple[str, ...] = ("EdDSA", "ES256")
    scopes: dict[str, ScopeInfo]
    leeway_s: int = 30
    require_dpop: bool = False  # Bearer tokens without cnf.jkt rejected for mutating tools
    dpop_max_age_s: int = Field(default=60, gt=0)
    ciba: CibaConfig | None = None
    rar_usage_ttl_s: int = Field(default=30 * 24 * 3600, gt=0)  # P5: when no valid_until

    @model_validator(mode="after")
    def _one_jwks_source(self) -> AuthorizationConfig:
        if (self.jwks_file is None) == (self.jwks_uri is None):
            raise ValueError("exactly one of authorization.jwks_file / jwks_uri is required")
        return self


class AgentsConfig(_Frozen):
    registered_only: bool = True
    allowed_directories: tuple[str, ...] = ()


class SignatureConfig(_Frozen):
    max_age_s: int = Field(default=60, gt=0)
    require_nonce: bool = True  # R2: without a nonce a captured request replays within max_age


class LimitsConfig(_Frozen):
    rpm_per_agent: int = Field(default=600, gt=0)
    rpm_per_user: int = Field(default=30, gt=0)
    max_body_bytes: int = Field(default=1024 * 1024, gt=0)


class MeteringConfig(_Frozen):
    db_path: str = "var/aci.db"
    price_krw: dict[str, int] = Field(default_factory=dict)
    billable_http_status: tuple[int, ...] = DEFAULT_BILLABLE_HTTP_STATUS  # R9


class IdempotencyConfig(_Frozen):
    ttl_s: int = Field(default=24 * 3600, gt=0)
    denied_ttl_s: int = Field(default=600, gt=0)  # P2: denied / limit responses
    max_keys_per_user: int = Field(default=DEFAULT_MAX_IDEM_KEYS_PER_OWNER, gt=0)  # P2


class ReceiptsConfig(_Frozen):
    signing_key_file: str
    retention_days: int = Field(default=1825, gt=0)  # published in the manifest


class AmountConfig(_Frozen):
    value: str  # JSON Pointer into tool arguments
    currency_const: str | None = None
    currency: str | None = None  # JSON Pointer alternative to currency_const


class RestBinding(_Frozen):
    method: str
    path: str

    @field_validator("path")
    @classmethod
    def _safe_path(cls, v: str) -> str:
        """A1: a path can never change the upstream origin (validated at load AND apply)."""
        check_rest_path(v)
        return v

    @field_validator("method")
    @classmethod
    def _upper(cls, v: str) -> str:
        method = v.upper()
        if method not in HTTP_METHODS:
            raise ValueError(f"unsupported HTTP method {v!r}")
        return method


class ToolConfig(_Frozen):
    scope: str
    description: str = ""
    title: str | None = None
    input_schema: dict[str, Any] = Field(
        default_factory=lambda: {"type": "object"}, validate_default=True)
    mutating: bool = False
    amount: AmountConfig | None = None
    result: str | None = None  # JSON Pointer into upstream result used as receipt "result"
    rest: RestBinding | None = None
    action: str | None = None  # RAR action name matched against authorization_details.actions
    approval_message: str | None = None  # CIBA binding_message template, e.g. "{date} {deposit:,}원"

    @field_validator("input_schema")
    @classmethod
    def _closed_schema(cls, v: dict[str, Any]) -> dict[str, Any]:
        """R6/P4: valid draft 2020-12 schema; every object is closed unless explicitly opened."""
        return close_input_schema(v)

    @field_validator("approval_message")
    @classmethod
    def _plain_fields_only(cls, v: str | None) -> str | None:
        if v is None:
            return v
        for _text, name, _spec, conv in string.Formatter().parse(v):
            if name is None:
                continue
            if not name.isidentifier() or conv is not None:
                raise ValueError(f"approval_message field {{{name}}} must be a plain argument name")
        return v

    @model_validator(mode="after")
    def _approval_fields_exist(self) -> ToolConfig:
        """A9: every {field} is an input_schema property (or the built-in service / tool)."""
        if self.approval_message is None:
            return self
        props = self.input_schema.get("properties")
        known = set(props) if isinstance(props, dict) else set()
        for _text, name, _spec, _conv in string.Formatter().parse(self.approval_message):
            if name is not None and name not in known | APPROVAL_BUILTINS:
                raise ValueError(f"approval_message field {{{name}}} is not an input_schema "
                                 "property")
        return self


class DevConfig(_Frozen):
    allow_insecure_http: bool = False
    allow_private_ips: bool = False
    allow_memory_multiworker: bool = False  # P11: memory state is per-process
    allow_insecure_admin: bool = False  # phase 4: plugin listener on a non-loopback bind w/o TLS


class ConfigHistoryConfig(_Frozen):
    """Where ConfigManager keeps previous versions and the hash-chained audit trail."""

    dir: str = "var/config-history"
    keep: int = Field(default=50, gt=0)


class GatewayConfig(_Frozen):
    public_base_url: str
    mcp_path: str = "/mcp"
    service: ServiceConfig
    upstream: Upstream
    authorization: AuthorizationConfig
    agents: AgentsConfig = AgentsConfig()
    directory: DirectoryConfig = DirectoryConfig()  # Phase 3: signed key directory responses
    signature: SignatureConfig = SignatureConfig()
    limits: LimitsConfig = LimitsConfig()
    metering: MeteringConfig = MeteringConfig()
    receipts: ReceiptsConfig
    idempotency: IdempotencyConfig = IdempotencyConfig()
    state: StateConfig = StateConfig()
    tools: dict[str, ToolConfig] = Field(default_factory=dict)
    methods: dict[str, str] = Field(default_factory=dict)  # R4: extra MCP method -> required scope
    dev: DevConfig = DevConfig()
    # phase 4: optional plugins, loaded only when named here (validated by each plugin's model)
    plugins: dict[str, dict[str, Any]] = Field(default_factory=dict)
    config_history: ConfigHistoryConfig = ConfigHistoryConfig()
    observability: ObservabilityConfig = ObservabilityConfig()  # restart-only
    base_dir: str = "."  # directory used to resolve relative file paths
    source_path: str | None = None  # gateway.yaml this config was loaded from (set by load_config)

    @field_validator("plugins", mode="before")
    @classmethod
    def _plugin_blocks(cls, v: Any) -> Any:
        if not isinstance(v, dict):
            return v
        for name, block in v.items():
            if not isinstance(name, str) or not name.isidentifier():
                raise ValueError(f"plugins: invalid plugin name {name!r}")
            if block is not None and not isinstance(block, dict):
                raise ValueError(f"plugins.{name} must be a mapping")
        return {name: block or {} for name, block in v.items()}

    @field_validator("public_base_url")
    @classmethod
    def _strip_slash(cls, v: str) -> str:
        return v.rstrip("/")

    @model_validator(mode="after")
    def _check_tools(self) -> GatewayConfig:
        for name, tool in self.tools.items():
            if tool.scope not in self.authorization.scopes:
                raise ValueError(f"tool {name!r}: scope {tool.scope!r} not in authorization.scopes")
            if self.upstream.type == "rest" and tool.rest is None:
                raise ValueError(f"tool {name!r}: 'rest' binding required in rest upstream mode")
            step_up = self.authorization.scopes[tool.scope].step_up
            if step_up == "ciba" and self.authorization.ciba is None:
                raise ValueError(f"tool {name!r}: scope requires CIBA but authorization.ciba is unset")
            if (step_up is not None or tool.amount is not None) and not tool.mutating:
                # P3: the L3 controls (step-up, RAR, idempotency, receipts) run only when mutating
                raise ValueError(f"tool {name!r}: amount / step-up scope requires mutating: true")
        for method, scope in self.methods.items():
            self._check_method(method, scope)
        return self

    def _check_method(self, method: str, scope: str) -> None:
        if scope not in self.authorization.scopes:
            raise ValueError(f"method {method!r}: scope {scope!r} not in authorization.scopes")
        if method in RESERVED_METHODS or method.startswith("notifications/"):
            raise ValueError(f"method {method!r} is handled by the gateway and cannot be mapped")
        if self.authorization.scopes[scope].step_up is not None:  # P3: no step-up bypass
            raise ValueError(f"method {method!r}: a step-up scope cannot be mapped")

    @property
    def resource(self) -> str:
        """OAuth protected resource identifier (token audience)."""
        return self.public_base_url + self.mcp_path

    @property
    def expected_authority(self) -> str:
        """R2: @authority this gateway answers for (from public_base_url, default port dropped)."""
        parts = urlsplit(self.public_base_url)
        host = (parts.hostname or "").lower()
        default = {"https": 443, "http": 80}.get(parts.scheme)
        if parts.port is None or parts.port == default:
            return host
        return f"{host}:{parts.port}"

    @property
    def resource_metadata_url(self) -> str:
        return self.public_base_url + "/.well-known/oauth-protected-resource"

    def resolve_path(self, path: str) -> Path:
        p = Path(path)
        return p if p.is_absolute() else Path(self.base_dir) / p


LOCAL_KEYS = ("base_dir", "source_path")  # derived at load time, never written back to YAML


def read_config_source(path: str | os.PathLike[str]) -> dict[str, Any]:
    """Raw gateway.yaml mapping (no derived keys)."""
    cfg_path = Path(path)
    with cfg_path.open(encoding="utf-8") as fh:
        data = yaml.safe_load(fh) or {}
    if not isinstance(data, dict):
        raise ValueError(f"{cfg_path}: top-level YAML must be a mapping")
    for key in LOCAL_KEYS:
        data.pop(key, None)
    return data


def config_from_source(raw: dict[str, Any], source_path: Path) -> GatewayConfig:
    data = {**raw, "base_dir": str(source_path.parent), "source_path": str(source_path)}
    return GatewayConfig.model_validate(data)


def load_config(path: str | os.PathLike[str] | None = None) -> GatewayConfig:
    """Load and validate gateway.yaml (default path from $ACI_GATEWAY_CONFIG)."""
    raw_path = path or os.environ.get(CONFIG_ENV_VAR)
    if not raw_path:
        raise ValueError(f"config path not given and ${CONFIG_ENV_VAR} is not set")
    cfg_path = Path(raw_path).resolve()
    return config_from_source(read_config_source(cfg_path), cfg_path)
