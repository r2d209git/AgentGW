"""`Observability`: the per-app facade tying metrics, events, timeseries, agents and queries."""

from __future__ import annotations

import hashlib
import logging
import time
from collections.abc import Callable, Iterable
from typing import TYPE_CHECKING, Any

from aci_gateway.observability import hooks
from aci_gateway.observability.agents import AgentTracker
from aci_gateway.observability.catalog import TOOL_NONE, build_metrics
from aci_gateway.observability.codec import UserHasher
from aci_gateway.observability.config import ObservabilityConfig
from aci_gateway.observability.event_store import EventStore
from aci_gateway.observability.events import EventLog
from aci_gateway.observability.hooks import RequestScope
from aci_gateway.observability.listener import MetricsListener
from aci_gateway.observability.queries import ObservabilityQueries
from aci_gateway.observability.timeseries import Timeseries

if TYPE_CHECKING:
    from aci_gateway.config import GatewayConfig
    from aci_gateway.storage import Database

Clock = Callable[[], float]
DIRECTORY_EVENT_OUTCOMES = frozenset({"stale_served", "failed", "gone", "blocked", "unsigned"})
CIBA_SEVERITY = {"approved": "info", "denied": "warning", "timeout": "warning",
                 "unavailable": "error"}
UPSTREAM_ERROR_OUTCOMES = frozenset({"upstream_error", "unknown", "not_sent"})
log = logging.getLogger("aci_gateway.observability")


def config_sha(config: Any) -> str:
    """Default config version: sha256 of the validated config's JSON form."""
    dump = config.model_dump_json() if hasattr(config, "model_dump_json") else repr(config)
    return hashlib.sha256(dump.encode("utf-8")).hexdigest()


def _tool_names(config: Any) -> list[str]:
    return [*getattr(config, "tools", {}), *getattr(config, "methods", {})]


class Observability:
    def __init__(
        self, cfg: ObservabilityConfig | None = None, *, clock: Clock = time.time,
        db: Database | None = None, store: Any = None, fetcher: Any = None,
        receipt_jwks: dict[str, Any] | None = None, tool_names: Iterable[str] = (),
        version: str = "",
    ) -> None:
        self.cfg = cfg or ObservabilityConfig()
        self.clock = clock
        self.started_at = clock()
        self.version = version
        self.config_sha: str | None = None
        self.metrics = build_metrics(tool_names)
        self.metrics.build_info.set(version or "unknown")
        self.hash_user = UserHasher(db.install_salt if db is not None else None)  # A8
        self.events = EventLog(self.cfg.event_buffer, clock=clock, hasher=self.hash_user)
        self.event_store = (EventStore(db, clock=clock, retention_days=self.cfg.event_retention_days)
                            if db is not None else None)
        if self.event_store is not None:
            self.events.set_sink(self.event_store.persist)
        self.timeseries = Timeseries(clock)
        self.agents = AgentTracker(clock)
        self.queries = ObservabilityQueries(self, db=db, store=store, fetcher=fetcher,
                                            receipt_jwks=receipt_jwks)
        self._listener: MetricsListener | None = None

    @classmethod
    def create(cls, config: GatewayConfig, *, db: Database | None = None, clock: Clock = time.time,
               store: Any = None, fetcher: Any = None,
               receipt_jwks: dict[str, Any] | None = None) -> Observability:
        from aci_gateway import __version__

        obs = cls(getattr(config, "observability", None), clock=clock, db=db, store=store,
                  fetcher=fetcher, receipt_jwks=receipt_jwks, tool_names=_tool_names(config),
                  version=__version__)
        obs.on_config(config, config_sha(config))
        return obs

    # lifecycle -------------------------------------------------------------------------------

    async def start(self) -> None:
        """Lifespan startup: bind for lifespan-time alarms, purge old events, start /metrics."""
        hooks.bind(self)
        if self.event_store is not None:
            purged = await self.event_store.purge()
            if purged:
                log.info("purged %d expired admin events", purged)
        if self.cfg.metrics_bind is not None and self._listener is None:
            self._listener = MetricsListener(self.cfg.metrics_bind, self.metrics.registry)
            await self._listener.start()

    async def stop(self) -> None:
        if self._listener is not None:
            await self._listener.stop()
            self._listener = None

    def on_config(self, config: Any, sha: str) -> None:
        """Config loaded or hot-swapped: rebuild the tool label allow-list and the version."""
        self.metrics.set_tools(_tool_names(config))
        self.metrics.config_version.set(sha)
        self.config_sha = sha

    def config_change(self, *, author: str, action: str, before_sha: str | None,
                      after_sha: str | None, comment: str = "",
                      audit_head: dict[str, Any] | None = None) -> None:
        """Persisted config_change event; A3: carries the audit chain head {id, hash} (also the
        aci_config_audit_head metric) so truncation is detectable against external copies."""
        before, after = (before_sha or "-")[:12], (after_sha or "-")[:12]
        head = ""
        if audit_head is not None:
            head = f" [audit_head id={audit_head.get('id')} hash={audit_head.get('hash')}]"
            self.set_audit_head(audit_head)
        self.events.record("config_change", action, f"{action} {before} -> {after} by {author}"
                           f"{head}: {comment}", severity="info")

    def set_audit_head(self, audit_head: dict[str, Any]) -> None:
        head_id = int(audit_head["id"])
        self.metrics.audit_head.set(str(head_id), head_id)

    # hook callbacks (called through aci_gateway.observability.hooks) -------------------------

    def on_request(self, scope: RequestScope, status: int, duration_s: float) -> None:
        tool = scope.tool or TOOL_NONE
        result = scope.result or ("ok" if status < 400 else "error")
        code = scope.code or ("ok" if status < 400 else
                              "internal_error" if status >= 500 else "http_error")
        m = self.metrics
        m.requests.inc(tool=tool, result=result, code=code)
        m.request_duration.observe(duration_s, tool=tool)
        self.timeseries.record_request(duration_s, result)
        if scope.agent is not None:
            self.agents.seen(scope.agent, scope.agent_directory, scope.agent_keyid)

    def on_denial(self, reason: str, code: str, message: str, scope: RequestScope | None) -> None:
        self.metrics.denials.inc(reason=reason)
        s = scope or RequestScope()
        self.events.record("denied", code, f"{reason}: {message}", severity="warning",
                           tool=s.tool, agent=s.agent, hashed_user=s.user_hash)

    def on_alarm(self, kind: str, message: str, *, tool: str | None, agent: str | None,
                 user: str | None) -> None:
        self.metrics.alarms.inc(kind=kind)
        self.events.record("alarm", kind, message, severity="critical", tool=tool, agent=agent,
                           user=user)
        if kind == "upstream_unknown":
            self.events.record("upstream_unknown", kind, message, severity="error", tool=tool,
                               agent=agent, user=user)

    def on_upstream(self, outcome: str, duration_s: float) -> None:
        self.metrics.upstream.inc(outcome=outcome)
        self.metrics.upstream_duration.observe(duration_s)
        self.timeseries.record_upstream(outcome in UPSTREAM_ERROR_OUTCOMES)

    def on_idempotency(self, state: str) -> None:
        self.metrics.idempotency.inc(state=state)

    def on_ciba(self, outcome: str, detail: str | None, scope: RequestScope | None) -> None:
        self.metrics.ciba.inc(outcome=outcome)
        s = scope or RequestScope()
        self.events.record("ciba", outcome, detail or f"step-up {outcome}",
                           severity=CIBA_SEVERITY.get(outcome, "warning"), tool=s.tool,
                           agent=s.agent, hashed_user=s.user_hash)

    def on_directory(self, outcome: str, url: str, detail: str | None) -> None:
        self.metrics.directory.inc(outcome=outcome)
        if outcome in DIRECTORY_EVENT_OUTCOMES:
            self.events.record("directory", outcome, f"{url}: {detail or outcome}",
                               severity="warning")

    def on_receipt(self, result: str) -> None:
        self.metrics.receipts.inc(result=result)

    def on_state_error(self) -> None:
        self.metrics.state_errors.inc()
