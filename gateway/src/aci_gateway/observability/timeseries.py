"""In-process ring of 1-minute buckets (7 days): requests, errors, denials, latency, upstream."""

from __future__ import annotations

import threading
from collections import deque
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from typing import Any

from aci_gateway.observability.metrics import DURATION_BUCKETS_S

MINUTE_S = 60
RETENTION_S = 7 * 86_400
WINDOWS = {"1h": 3_600, "24h": 86_400, "7d": RETENTION_S}
DEFAULT_STEP_S = {"1h": 60, "24h": 300, "7d": 3_600}
MAX_POINTS = 2_016
COUNT_METRICS = ("requests", "errors", "denials", "upstream_requests", "upstream_errors")
LATENCY_METRICS = {"latency_p50": 0.50, "latency_p95": 0.95, "latency_p99": 0.99}
METRICS = (*COUNT_METRICS, *LATENCY_METRICS)


@dataclass
class _Bucket:
    minute: int
    requests: int = 0
    errors: int = 0
    denials: int = 0
    upstream_requests: int = 0
    upstream_errors: int = 0
    latency: list[int] = field(default_factory=lambda: [0] * (len(DURATION_BUCKETS_S) + 1))


def quantile_ms(counts: list[int], q: float) -> float | None:
    """Estimate a quantile from histogram bucket counts (linear inside the bucket)."""
    total = sum(counts)
    if total == 0:
        return None
    target = q * total
    seen = 0
    for i, count in enumerate(counts):
        if count and seen + count >= target:
            lower = DURATION_BUCKETS_S[i - 1] if i > 0 else 0.0
            upper = DURATION_BUCKETS_S[min(i, len(DURATION_BUCKETS_S) - 1)]
            frac = (target - seen) / count
            return round((lower + (upper - lower) * frac) * 1000, 1)
        seen += count
    return round(DURATION_BUCKETS_S[-1] * 1000, 1)  # pragma: no cover - target <= total


def _merge(buckets: Iterable[_Bucket]) -> _Bucket:
    out = _Bucket(minute=0)
    for b in buckets:
        for name in COUNT_METRICS:
            setattr(out, name, getattr(out, name) + getattr(b, name))
        out.latency = [x + y for x, y in zip(out.latency, b.latency, strict=True)]
    return out


def _value(bucket: _Bucket, metric: str) -> float | None:
    if metric in LATENCY_METRICS:
        return quantile_ms(bucket.latency, LATENCY_METRICS[metric])
    return float(getattr(bucket, metric))


class Timeseries:
    def __init__(self, clock: Callable[[], float], retention_s: int = RETENTION_S) -> None:
        self._clock = clock
        self._keep = retention_s // MINUTE_S
        self._buckets: deque[_Bucket] = deque()
        self._lock = threading.Lock()

    def _current(self) -> _Bucket:
        minute = int(self._clock() // MINUTE_S)
        if self._buckets and self._buckets[-1].minute >= minute:  # same minute (or clock skew)
            return self._buckets[-1]
        self._buckets.append(_Bucket(minute))
        while self._buckets and self._buckets[0].minute <= minute - self._keep:
            self._buckets.popleft()
        return self._buckets[-1]

    def record_request(self, duration_s: float, result: str) -> None:
        index = next((i for i, b in enumerate(DURATION_BUCKETS_S) if duration_s <= b),
                     len(DURATION_BUCKETS_S))
        with self._lock:
            b = self._current()
            b.requests += 1
            b.errors += result == "error"
            b.denials += result == "denied"
            b.latency[index] += 1

    def record_upstream(self, is_error: bool) -> None:
        with self._lock:
            b = self._current()
            b.upstream_requests += 1
            b.upstream_errors += is_error

    def _since(self, start_minute: int) -> list[_Bucket]:
        with self._lock:
            return [b for b in self._buckets if b.minute >= start_minute]

    def summary(self, window_s: int) -> dict[str, Any]:
        now_minute = int(self._clock() // MINUTE_S)
        merged = _merge(self._since(now_minute - window_s // MINUTE_S + 1))
        return {
            **{name: getattr(merged, name) for name in COUNT_METRICS},
            "latency_ms": {k.removeprefix("latency_"): _value(merged, k) for k in LATENCY_METRICS},
        }

    def query(self, metric: str, window: str, step_s: int | None = None) -> list[dict[str, Any]]:
        """[{t, value, labels}] oldest first; t = slot start (epoch s). ValueError on bad args."""
        if metric not in METRICS:
            raise ValueError(f"unknown metric {metric!r}; expected one of {METRICS}")
        if window not in WINDOWS:
            raise ValueError(f"window must be one of {tuple(WINDOWS)}")
        span = WINDOWS[window]
        step = DEFAULT_STEP_S[window] if step_s is None else step_s
        if step < MINUTE_S or step % MINUTE_S or step > span or span // step > MAX_POINTS:
            raise ValueError(f"step must be a multiple of 60 between 60 and {span} "
                             f"with at most {MAX_POINTS} points")
        step_min = step // MINUTE_S
        end = int(self._clock() // MINUTE_S) + 1
        start = end - span // MINUTE_S
        start -= start % step_min
        slots: dict[int, list[_Bucket]] = {}
        for b in self._since(start):
            slots.setdefault((b.minute - start) // step_min, []).append(b)
        count = -(-(end - start) // step_min)
        return [{"t": (start + i * step_min) * MINUTE_S, "labels": {},
                 "value": _value(_merge(slots.get(i, ())), metric)} for i in range(count)]
