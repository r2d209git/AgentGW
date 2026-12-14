"""Bounded in-memory record of agents seen by this process (directory, key, last seen, 24h count)."""

from __future__ import annotations

import threading
from collections import OrderedDict
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

MAX_AGENTS = 10_000
DAY_MINUTES = 24 * 60


@dataclass
class _Agent:
    directory_url: str | None = None
    keyid: str | None = None
    last_seen: float = 0.0
    minutes: dict[int, int] = field(default_factory=dict)  # epoch minute -> requests


class AgentTracker:
    def __init__(self, clock: Callable[[], float], max_agents: int = MAX_AGENTS) -> None:
        self._clock = clock
        self._max = max_agents
        self._agents: OrderedDict[str, _Agent] = OrderedDict()
        self._lock = threading.Lock()

    def seen(self, agent: str, directory_url: str | None, keyid: str | None) -> None:
        now = self._clock()
        minute = int(now // 60)
        with self._lock:
            rec = self._agents.get(agent) or _Agent()
            self._agents[agent] = rec
            self._agents.move_to_end(agent)
            rec.directory_url = directory_url or rec.directory_url
            rec.keyid = keyid or rec.keyid
            rec.last_seen = now
            rec.minutes[minute] = rec.minutes.get(minute, 0) + 1
            for old in [m for m in rec.minutes if m <= minute - DAY_MINUTES]:
                del rec.minutes[old]
            while len(self._agents) > self._max:
                self._agents.popitem(last=False)

    def snapshot(self) -> list[dict[str, Any]]:
        """Most recently seen first."""
        floor = int(self._clock() // 60) - DAY_MINUTES
        with self._lock:
            items = [(k, v.directory_url, v.keyid, v.last_seen,
                      sum(n for m, n in v.minutes.items() if m > floor))
                     for k, v in reversed(self._agents.items())]
        return [{"agent": a, "directory_url": d, "last_keyid": k, "last_seen": s,
                 "requests_24h": n} for a, d, k, s, n in items]
