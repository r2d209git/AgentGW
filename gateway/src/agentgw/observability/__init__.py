"""Core observability primitives (phase 4): metrics registry, event log, timeseries, queries.

Cheap and always on; the admin console plugin only reads them through the plugin API.
Code paths report through the helpers in `agentgw.observability.hooks`.
"""

from agentgw.observability.asgi import ObservabilityMiddleware, install_observability
from agentgw.observability.codec import UserHasher, user_hash
from agentgw.observability.config import ObservabilityConfig
from agentgw.observability.core import Observability, config_sha
from agentgw.observability.events import Event, EventLog
from agentgw.observability.hooks import (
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
)
from agentgw.observability.metrics import CONTENT_TYPE, MetricsRegistry
from agentgw.observability.queries import ObservabilityQueries
from agentgw.observability.timeseries import Timeseries

__all__ = [
    "CONTENT_TYPE",
    "Event",
    "EventLog",
    "MetricsRegistry",
    "Observability",
    "ObservabilityConfig",
    "ObservabilityMiddleware",
    "ObservabilityQueries",
    "Timeseries",
    "UserHasher",
    "alarm",
    "annotate",
    "config_sha",
    "install_observability",
    "observe_ciba",
    "observe_directory",
    "observe_error",
    "observe_idempotency",
    "observe_receipt",
    "observe_rpc_error",
    "observe_state_error",
    "track_upstream",
    "user_hash",
]
