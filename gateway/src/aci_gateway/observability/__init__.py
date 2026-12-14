"""Core observability primitives (phase 4): metrics registry, event log, timeseries, queries.

Cheap and always on; the admin console plugin only reads them through the plugin API.
Code paths report through the helpers in `aci_gateway.observability.hooks`.
"""

from aci_gateway.observability.asgi import ObservabilityMiddleware, install_observability
from aci_gateway.observability.codec import UserHasher, user_hash
from aci_gateway.observability.config import ObservabilityConfig
from aci_gateway.observability.core import Observability, config_sha
from aci_gateway.observability.events import Event, EventLog
from aci_gateway.observability.hooks import (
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
from aci_gateway.observability.metrics import CONTENT_TYPE, MetricsRegistry
from aci_gateway.observability.queries import ObservabilityQueries
from aci_gateway.observability.timeseries import Timeseries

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
