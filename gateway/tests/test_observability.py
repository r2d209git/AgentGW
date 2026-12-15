"""Phase 4 observability primitives: metrics registry, events, timeseries, hooks, listener."""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import logging

import httpx
import pytest

from agentgw import errors
from agentgw.jsonrpc import RpcError
from agentgw.observability import (
    CONTENT_TYPE,
    EventLog,
    Observability,
    ObservabilityConfig,
    UserHasher,
    alarm,
    annotate,
    observe_ciba,
    observe_directory,
    observe_error,
    observe_idempotency,
    observe_receipt,
    observe_rpc_error,
    observe_state_error,
    track_upstream,
    user_hash,
)
from agentgw.observability import hooks
from agentgw.observability.catalog import build_metrics, denial_reason
from agentgw.observability.codec import clean_text, jws_parts
from agentgw.observability.config import is_loopback, parse_bind
from agentgw.observability.listener import MetricsListener
from agentgw.observability.metrics import MetricsRegistry, fixed
from agentgw.observability.timeseries import Timeseries, quantile_ms
from conftest import FakeClock

# -- metrics ---------------------------------------------------------------------------------


def test_unknown_label_values_become_other() -> None:
    m = build_metrics(["buy"])
    m.requests.inc(tool="buy", result="ok", code="ok")
    m.requests.inc(tool="attacker-chosen-name", result="weird", code="aci_nope")
    assert m.requests.value(tool="buy", result="ok", code="ok") == 1
    assert m.requests.value(tool="other", result="other", code="other") == 1
    text = m.registry.render()
    assert 'agentgw_requests_total{tool="other",result="other",code="other"} 1' in text
    assert "attacker" not in text


def test_tool_allow_list_follows_config_reload() -> None:
    m = build_metrics(["old"])
    m.set_tools(["new"])
    m.requests.inc(tool="old", result="ok", code="ok")
    m.requests.inc(tool="new", result="ok", code="ok")
    m.requests.inc(tool="none", result="ok", code="ok")
    assert m.requests.value(tool="other", result="ok", code="ok") == 1
    assert m.requests.value(tool="new", result="ok", code="ok") == 1
    assert m.requests.value(tool="none", result="ok", code="ok") == 1


def test_histogram_and_info_render_prometheus_text() -> None:
    m = build_metrics(["t"])
    m.request_duration.observe(0.004, tool="t")
    m.request_duration.observe(40.0, tool="t")
    m.build_info.set("1.2.3")
    m.config_version.set("abc")
    m.state_errors.inc()
    text = m.registry.render()
    assert 'agentgw_request_duration_seconds_bucket{tool="t",le="0.005"} 1' in text
    assert 'agentgw_request_duration_seconds_bucket{tool="t",le="+Inf"} 2' in text
    assert 'agentgw_request_duration_seconds_count{tool="t"} 2' in text
    assert 'agentgw_request_duration_seconds_sum{tool="t"} 40.004' in text
    assert 'agentgw_build_info{version="1.2.3"} 1' in text
    assert 'agentgw_config_version_info{sha="abc"} 1' in text
    assert "agentgw_state_errors_total 1" in text
    assert "# TYPE agentgw_requests_total counter" in text
    assert m.request_duration.count(tool="t") == 2
    assert CONTENT_TYPE.startswith("text/plain; version=0.0.4")


def test_registry_rejects_bad_usage() -> None:
    reg = MetricsRegistry()
    c = reg.counter("x_total", "x", kind=fixed(["a"]))
    with pytest.raises(ValueError):
        reg.counter("x_total", "dup")
    with pytest.raises(ValueError):
        c.inc(-1, kind="a")
    with pytest.raises(ValueError):
        c.inc(kind="a", extra="b")
    assert reg.get("x_total") is c and reg.get("missing") is None
    c.inc(kind='a"\n\\')  # escaped even though it maps to "other"
    assert 'x_total{kind="other"} 1' in reg.render()


def test_denial_reason_mapping() -> None:
    assert denial_reason("aci_limit_exceeded") == "limit"
    assert denial_reason("aci_token_invalid", 'DPoP error="invalid_dpop_proof"') == "dpop"
    assert denial_reason("aci_token_invalid", "Bearer x") == "token"
    assert denial_reason("aci_upstream_error") is None


# -- codec / config --------------------------------------------------------------------------


def test_user_hash_is_12_hex_of_sha256() -> None:
    salt = b"s" * 32
    expected = hmac.new(salt, b"user-1", hashlib.sha256).hexdigest()[:32]
    assert user_hash("user-1", salt) == expected and len(expected) == 32
    assert user_hash("user-1", b"t" * 32) != expected  # keyed: no cross-install dictionary
    assert user_hash("", salt) is None and user_hash(None, salt) is None
    assert UserHasher(salt)("user-1") == expected
    assert UserHasher()("user-1") != UserHasher()("user-1")  # never unsalted
    with pytest.raises(ValueError):
        UserHasher(b"short")


def test_codec_helpers() -> None:
    assert jws_parts("garbage") == ({}, {})
    assert jws_parts("e30.W10.x") == ({}, {})  # payload is a list, not an object
    assert clean_text("a\x00b\n  c", 10) == "a b c"


def test_bind_parsing() -> None:
    assert parse_bind("127.0.0.1:9102") == ("127.0.0.1", 9102)
    assert parse_bind("[::1]:0") == ("::1", 0)
    for bad in ("9102", "host:", "h:99999", ":80"):
        with pytest.raises(ValueError):
            parse_bind(bad)
    with pytest.raises(ValueError):
        ObservabilityConfig(metrics_bind="nope")
    assert is_loopback("localhost") and is_loopback("::1") and not is_loopback("0.0.0.0")
    assert not is_loopback("example.com")


# -- events ----------------------------------------------------------------------------------


def test_event_ring_is_bounded_and_ids_increase() -> None:
    clock = FakeClock()
    hasher = UserHasher(b"k" * 32)
    log = EventLog(3, clock=clock, hasher=hasher)
    ids = [log.record("denied", "c", f"m{i}", user="alice").id for i in range(5)]
    assert ids == sorted(set(ids))
    recent = log.recent()
    assert [e.message for e in recent] == ["m4", "m3", "m2"]
    assert recent[0].user_hash == hasher("alice") and "alice" not in str(recent[0])
    assert [e.message for e in log.recent(since_id=ids[3])] == ["m4"]
    assert log.recent(kind="alarm") == []
    assert log.count(["denied"], clock.now) == 3


def test_event_validation_and_sink_failure(caplog: pytest.LogCaptureFixture) -> None:
    log = EventLog(10)
    with pytest.raises(ValueError):
        log.record("nope", "c", "m")
    with pytest.raises(ValueError):
        log.record("alarm", "c", "m", severity="loud")

    def broken(_event: object) -> None:
        raise RuntimeError("disk full")

    log.set_sink(broken)
    with caplog.at_level(logging.ERROR):
        event = log.record("alarm", "k", "x" * 2000)
    assert len(event.message) == 500 and "event persistence failed" in caplog.text
    log.record("denied", "c", "not persisted")  # sink not called for non-persisted kinds


# -- timeseries ------------------------------------------------------------------------------


def test_timeseries_buckets_and_quantiles() -> None:
    clock = FakeClock(1_800_000_000.0)
    ts = Timeseries(clock)
    for _ in range(9):
        ts.record_request(0.004, "ok")
    ts.record_request(2.0, "error")
    ts.record_request(0.02, "denied")
    ts.record_upstream(True)
    ts.record_upstream(False)
    s = ts.summary(60)
    assert (s["requests"], s["errors"], s["denials"]) == (11, 1, 1)
    assert (s["upstream_requests"], s["upstream_errors"]) == (2, 1)
    assert s["latency_ms"]["p50"] is not None and s["latency_ms"]["p50"] <= 5.0
    assert s["latency_ms"]["p99"] > 1000
    points = ts.query("requests", "1h")
    assert len(points) == 60 and points[-1]["value"] == 11 and points[0]["value"] == 0
    assert ts.query("latency_p95", "1h")[0]["value"] is None
    clock.now += 3 * 3_600
    assert ts.summary(3_600)["requests"] == 0
    assert sum(p["value"] for p in ts.query("requests", "24h", 3_600)) == 11


def test_timeseries_retention_and_validation() -> None:
    clock = FakeClock(1_800_000_000.0)
    ts = Timeseries(clock)
    ts.record_request(0.1, "ok")
    clock.now += 8 * 86_400
    ts.record_request(0.1, "ok")
    assert sum(p["value"] for p in ts.query("requests", "7d")) == 1
    for metric, window, step in (("bogus", "1h", None), ("requests", "2h", None),
                                 ("requests", "1h", 90), ("requests", "1h", 7_200),
                                 ("requests", "7d", 60)):
        with pytest.raises(ValueError):
            ts.query(metric, window, step)
    assert quantile_ms([0] * 13, 0.5) is None
    assert quantile_ms([0] * 12 + [3], 0.5) == 30_000.0


# -- hooks -----------------------------------------------------------------------------------


def _bound() -> tuple[Observability, hooks.RequestScope, list[object]]:
    obs = Observability(clock=FakeClock(), tool_names=["buy"])
    tokens = [hooks.bind(obs)]
    scope, tok = hooks.begin_request()
    tokens.append(tok)
    return obs, scope, tokens


def _unbind(tokens: list[object]) -> None:
    hooks.end_request(tokens[1])  # type: ignore[arg-type]
    hooks.unbind(tokens[0])  # type: ignore[arg-type]


def test_helpers_are_noops_without_an_app() -> None:
    assert hooks.current() is None and hooks.current_scope() is None
    annotate(tool="x", user="u")
    observe_error(errors.rate_limited(1, "agent"))
    observe_rpc_error(-32601)
    observe_idempotency("new")
    observe_ciba("approved")
    observe_directory("hit", "https://d")
    observe_receipt("issued")
    observe_state_error()
    with track_upstream() as t:
        t.status("ok")


def test_denial_records_metric_event_and_scope() -> None:
    obs, scope, tokens = _bound()
    try:
        annotate(tool="buy", agent="https://agent.example", user="user-raw-sub")
        errors.limit_exceeded("over budget").to_response()
    finally:
        _unbind(tokens)
    assert scope.result == "denied" and scope.code == "aci_limit_exceeded"
    assert obs.metrics.denials.value(reason="limit") == 1
    event = obs.events.recent(kind="denied")[0]
    assert event.tool == "buy" and event.user_hash == obs.hash_user("user-raw-sub")
    assert "user-raw-sub" not in str(event.to_dict())


def test_error_and_rpc_codes_set_scope() -> None:
    obs, scope, tokens = _bound()
    try:
        errors.upstream_error("boom").to_response()
        assert (scope.result, scope.code) == ("error", "aci_upstream_error")
        errors.upstream_unknown("lost").outcome_unknown_response()
        assert scope.code == "aci_upstream_outcome_unknown"
        observe_rpc_error(-32602)
        assert scope.code == "rpc_invalid_params"
        errors.dpop_invalid("bad proof").to_response()
    finally:
        _unbind(tokens)
    assert obs.metrics.denials.value(reason="dpop") == 1


def test_alarm_logs_and_records(caplog: pytest.LogCaptureFixture) -> None:
    obs, _scope, tokens = _bound()
    try:
        with caplog.at_level(logging.ERROR):
            alarm("upstream_unknown", "timed out", tool="buy", agent="a", user="u",
                  request_id="req_1")
    finally:
        _unbind(tokens)
    assert "ALARM upstream_unknown tool=buy" in caplog.text
    assert obs.metrics.alarms.value(kind="upstream_unknown") == 1
    kinds = [e.kind for e in obs.events.recent()]
    assert kinds == ["upstream_unknown", "alarm"]


async def test_track_upstream_classifies_outcomes() -> None:
    obs, _scope, tokens = _bound()
    cases = [
        (errors.upstream_unknown("x"), "unknown"),
        (errors.upstream_error("upstream unreachable: ConnectError"), "not_sent"),
        (errors.upstream_error("HTTP 500"), "upstream_error"),
        (RpcError(-32602, "bad"), "tool_error"),
        (asyncio.CancelledError(), "unknown"),
    ]
    try:
        for exc, _ in cases:
            with pytest.raises(type(exc)), track_upstream():
                raise exc
        with track_upstream() as t:
            t.status("tool_error")
        with track_upstream():
            pass
    finally:
        _unbind(tokens)
    up = obs.metrics.upstream
    assert up.value(outcome="unknown") == 2 and up.value(outcome="not_sent") == 1
    assert up.value(outcome="upstream_error") == 1 and up.value(outcome="tool_error") == 2
    assert up.value(outcome="ok") == 1
    assert obs.timeseries.summary(60)["upstream_errors"] == 4


def test_other_observers_and_config_change() -> None:
    obs, scope, tokens = _bound()
    try:
        annotate(agent="https://a.example", agent_directory="https://a.example/d",
                 agent_keyid="kid1", user="u")
        observe_idempotency("conflict")
        observe_ciba("denied")
        observe_directory("hit", "https://d")
        observe_directory("unsigned", "https://d", "no signature")
        observe_receipt("issued")
        observe_state_error()
        obs.on_request(scope, 200, 0.01)
        obs.on_request(hooks.RequestScope(), 503, 0.01)
        obs.on_request(hooks.RequestScope(), 404, 0.01)
    finally:
        _unbind(tokens)
    m = obs.metrics
    assert m.idempotency.value(state="conflict") == 1 and m.ciba.value(outcome="denied") == 1
    assert m.directory.value(outcome="hit") == 1 and m.receipts.value(result="issued") == 1
    assert m.state_errors.value() == 1
    assert m.requests.value(tool="none", result="error", code="internal_error") == 1
    assert m.requests.value(tool="none", result="error", code="http_error") == 1
    assert [e.kind for e in obs.events.recent()] == ["directory", "ciba"]
    assert obs.agents.snapshot()[0]["last_keyid"] == "kid1"
    obs.config_change(author="ops", action="apply", before_sha="a" * 64, after_sha=None,
                      comment="tighten")
    assert obs.events.recent(kind="config_change")[0].message.startswith("apply aaaaaaaaaaaa -> -")


def test_hook_failure_never_raises(caplog: pytest.LogCaptureFixture) -> None:
    class Broken:
        def __getattr__(self, name: str) -> object:
            raise RuntimeError("broken observer")

    token = hooks.bind(Broken())
    try:
        observe_idempotency("new")
        alarm("receipt_failed", "still logged")
        errors.limit_exceeded("x").to_response()
    finally:
        hooks.unbind(token)


# -- core-only /metrics listener -------------------------------------------------------------


async def test_metrics_listener_serves_only_metrics() -> None:
    obs = Observability(ObservabilityConfig(metrics_bind="127.0.0.1:0"), tool_names=["buy"])
    obs.metrics.requests.inc(tool="buy", result="ok", code="ok")
    await obs.start()
    try:
        assert obs._listener is not None
        port = obs._listener.bound_port
        async with httpx.AsyncClient(base_url=f"http://127.0.0.1:{port}") as client:
            ok = await client.get("/metrics")
            assert ok.status_code == 200 and ok.headers["content-type"] == CONTENT_TYPE
            assert 'agentgw_requests_total{tool="buy",result="ok",code="ok"} 1' in ok.text
            assert (await client.get("/admin")).status_code == 404
            assert (await client.post("/metrics")).status_code == 405
    finally:
        await obs.stop()
        hooks.unbind(hooks._current.set(None))


async def test_metrics_listener_bind_failure_is_reported(
    caplog: pytest.LogCaptureFixture,
) -> None:
    first = MetricsListener("127.0.0.1:0", MetricsRegistry())
    await first.start()
    try:
        taken = MetricsListener(f"0.0.0.0:{first.bound_port}", MetricsRegistry())
        with caplog.at_level(logging.WARNING), pytest.raises(OSError):
            await taken.start()
        assert "non-loopback" in caplog.text
    finally:
        await first.stop()
        await first.stop()  # idempotent

