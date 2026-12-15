"""The ACI metric set and the bounded label vocabularies (contract: admin-console.md)."""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from dataclasses import dataclass

from agentgw.observability.metrics import (
    Counter,
    Histogram,
    Info,
    LabelSet,
    MetricsRegistry,
    fixed,
)

TOOL_NONE = "none"  # requests that are not a tool call (initialize, tools/list, ...)
RESULTS = ("ok", "error", "denied")
DENIAL_CODES: Mapping[str, str] = {  # AciError code -> denial reason
    "aci_limit_exceeded": "limit",
    "aci_step_up_denied": "step_up_denied",
    "aci_step_up_required": "step_up_required",
    "aci_insufficient_scope": "scope",
    "aci_signature_invalid": "signature",
    "aci_signature_replay": "signature",
    "aci_agent_not_allowed": "signature",
    "aci_token_invalid": "token",
    "aci_rate_limited": "rate_limited",
}
DENIAL_REASONS = ("limit", "step_up_denied", "step_up_required", "scope", "signature", "token",
                  "dpop", "rate_limited")
RPC_CODES = {-32700: "rpc_parse_error", -32600: "rpc_invalid_request",
             -32601: "rpc_method_not_found", -32602: "rpc_invalid_params",
             -32603: "rpc_internal_error"}
RESPONSE_CODES = (
    "ok", "aci_signature_invalid", "aci_signature_replay", "aci_agent_not_allowed",
    "aci_token_invalid", "aci_insufficient_scope", "aci_rate_limited", "aci_version_unsupported",
    "aci_bad_request", "aci_upstream_error", "aci_upstream_outcome_unknown",
    "aci_idempotency_error", "aci_limit_exceeded", "aci_step_up_denied", "aci_step_up_required",
    "aci_unavailable", "rpc_error", "http_error", "internal_error", *RPC_CODES.values(),
)
UPSTREAM_OUTCOMES = ("ok", "tool_error", "upstream_error", "unknown", "not_sent")
CIBA_OUTCOMES = ("approved", "denied", "timeout", "unavailable")
DIRECTORY_OUTCOMES = ("hit", "fetched", "stale_served", "throttled", "failed", "gone", "blocked",
                      "unsigned")
ALARM_KINDS = ("upstream_unknown", "receipt_failed", "idem_complete_failed", "metering_failed",
               "detached_cancelled", "event_persist_failed")
IDEMPOTENCY_STATES = ("new", "in_flight", "done", "conflict", "quota", "replayed")
RECEIPT_RESULTS = ("issued", "denied", "failed")


@dataclass(frozen=True)
class AciMetrics:
    registry: MetricsRegistry
    tools: LabelSet
    requests: Counter
    request_duration: Histogram
    upstream: Counter
    upstream_duration: Histogram
    denials: Counter
    ciba: Counter
    directory: Counter
    alarms: Counter
    idempotency: Counter
    state_errors: Counter
    receipts: Counter
    build_info: Info
    config_version: Info
    audit_head: Info

    def set_tools(self, names: Iterable[str]) -> None:
        self.tools.replace([*names, TOOL_NONE])


def build_metrics(tool_names: Iterable[str] = ()) -> AciMetrics:
    reg = MetricsRegistry()
    tools = LabelSet([*tool_names, TOOL_NONE])
    return AciMetrics(
        registry=reg,
        tools=tools,
        requests=reg.counter("agentgw_requests_total", "MCP requests by tool, result and code.",
                             tool=tools, result=fixed(RESULTS), code=fixed(RESPONSE_CODES)),
        request_duration=reg.histogram("agentgw_request_duration_seconds",
                                       "MCP request duration in seconds.", tool=tools),
        upstream=reg.counter("agentgw_upstream_requests_total", "Upstream calls by outcome.",
                             outcome=fixed(UPSTREAM_OUTCOMES)),
        upstream_duration=reg.histogram("agentgw_upstream_duration_seconds",
                                        "Upstream call duration in seconds."),
        denials=reg.counter("agentgw_denials_total", "Denied requests by reason.",
                            reason=fixed(DENIAL_REASONS)),
        ciba=reg.counter("agentgw_ciba_total", "CIBA step-up outcomes.", outcome=fixed(CIBA_OUTCOMES)),
        directory=reg.counter("agentgw_directory_fetch_total", "Agent key directory lookups.",
                              outcome=fixed(DIRECTORY_OUTCOMES)),
        alarms=reg.counter("agentgw_alarms_total", "Operator alarms by kind.",
                           kind=fixed(ALARM_KINDS)),
        idempotency=reg.counter("agentgw_idempotency_total", "Idempotency-Key lookups by state.",
                                state=fixed(IDEMPOTENCY_STATES)),
        state_errors=reg.counter("agentgw_state_errors_total", "State backend failures (503)."),
        receipts=reg.counter("agentgw_receipts_total", "Receipts by result.",
                             result=fixed(RECEIPT_RESULTS)),
        build_info=reg.info("agentgw_build_info", "Gateway build.", "version"),
        config_version=reg.info("agentgw_config_version_info", "Running config version.", "sha"),
        audit_head=reg.info("agentgw_config_audit_head",
                            "Config audit chain head (value = row id), A3.", "id"),
    )


def denial_reason(code: str, www_authenticate: str | None = None) -> str | None:
    reason = DENIAL_CODES.get(code)
    if reason == "token" and (www_authenticate or "").startswith("DPoP"):
        return "dpop"
    return reason


def rpc_code_label(code: int) -> str:
    return RPC_CODES.get(code, "rpc_error")
