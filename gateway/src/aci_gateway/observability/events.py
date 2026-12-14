"""Structured operator events: a bounded in-process ring plus an optional persistence sink."""

from __future__ import annotations

import logging
import threading
import time
from collections import deque
from collections.abc import Callable, Iterable
from dataclasses import asdict, dataclass
from typing import Any

from aci_gateway.observability.codec import UserHasher, clean_text

EVENT_KINDS = ("alarm", "denied", "config_change", "directory", "ciba", "upstream_unknown")
SEVERITIES = ("info", "warning", "error", "critical")
PERSISTED_KINDS = frozenset({"alarm", "config_change"})
MAX_MESSAGE_CHARS = 500
MAX_FIELD_CHARS = 200
MAX_LIMIT = 1000
log = logging.getLogger("aci_gateway.observability.events")


@dataclass(frozen=True)
class Event:
    id: int  # microsecond timestamp, strictly increasing per process (time-ordered, `since_id`)
    ts: float
    kind: str
    severity: str
    code: str
    message: str
    tool: str | None = None
    agent: str | None = None
    user_hash: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


EventSink = Callable[[Event], None]


def _opt(value: str | None) -> str | None:
    return clean_text(value, MAX_FIELD_CHARS) if value else None


def matches(event: Event, kind: str | None, severity: str | None, since_id: int | None) -> bool:
    return ((kind is None or event.kind == kind)
            and (severity is None or event.severity == severity)
            and (since_id is None or event.id > since_id))


class EventLog:
    def __init__(
        self, capacity: int = 5_000, *, clock: Callable[[], float] = time.time,
        sink: EventSink | None = None, hasher: UserHasher | None = None,
    ) -> None:
        self._hash_user = hasher or UserHasher()
        self._ring: deque[Event] = deque(maxlen=capacity)
        self._clock = clock
        self._sink = sink
        self._last_id = 0
        self._lock = threading.Lock()

    def set_sink(self, sink: EventSink | None) -> None:
        self._sink = sink

    def record(
        self, kind: str, code: str, message: str, *, severity: str = "info",
        tool: str | None = None, agent: str | None = None, user: str | None = None,
        hashed_user: str | None = None,
    ) -> Event:
        """`user` is the raw subject: only its hash is kept (or pass an existing `hashed_user`)."""
        if kind not in EVENT_KINDS:
            raise ValueError(f"unknown event kind {kind!r}")
        if severity not in SEVERITIES:
            raise ValueError(f"unknown severity {severity!r}")
        now = self._clock()
        with self._lock:
            self._last_id = max(self._last_id + 1, int(now * 1_000_000))
            event = Event(self._last_id, now, kind, severity, clean_text(code, MAX_FIELD_CHARS),
                          clean_text(message, MAX_MESSAGE_CHARS), _opt(tool), _opt(agent),
                          self._hash_user(user) if user is not None else _opt(hashed_user))
            self._ring.append(event)
        if kind in PERSISTED_KINDS and self._sink is not None:
            try:
                self._sink(event)
            except Exception:  # persistence must never break the request path
                log.exception("event persistence failed id=%s kind=%s", event.id, kind)
        return event

    def recent(
        self, *, since_id: int | None = None, kind: str | None = None,
        severity: str | None = None, limit: int = 100,
    ) -> list[Event]:
        """Newest first."""
        limit = max(1, min(limit, MAX_LIMIT))
        with self._lock:
            snapshot = list(self._ring)
        out: list[Event] = []
        for event in reversed(snapshot):
            if since_id is not None and event.id <= since_id:
                break
            if matches(event, kind, severity, None):
                out.append(event)
                if len(out) >= limit:
                    break
        return out

    def count(self, kinds: Iterable[str], since_ts: float) -> int:
        wanted = frozenset(kinds)
        with self._lock:
            return sum(1 for e in self._ring if e.kind in wanted and e.ts >= since_ts)
