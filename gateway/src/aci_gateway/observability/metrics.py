"""In-process metrics registry rendered in the Prometheus text exposition format (0.0.4).

Every label is bounded: a label value outside the metric's allow-set is recorded as `other`, so a
caller can never create unbounded series (tool names, agents and URLs are attacker-influenced).
"""

from __future__ import annotations

import math
import threading
from collections.abc import Callable, Iterable, Mapping

CONTENT_TYPE = "text/plain; version=0.0.4; charset=utf-8"
OTHER = "other"
DURATION_BUCKETS_S = (0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0, 30.0)

Allowed = Callable[[], frozenset[str]]
LabelKey = tuple[str, ...]


def _escape(value: str) -> str:
    return value.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n")


def _fmt(value: float) -> str:
    if math.isinf(value):
        return "+Inf" if value > 0 else "-Inf"
    if value == int(value) and abs(value) < 1e15:
        return str(int(value))
    return repr(float(value))


def _labels(names: Iterable[str], values: Iterable[str], extra: str = "") -> str:
    parts = [f'{n}="{_escape(v)}"' for n, v in zip(names, values, strict=True)]
    if extra:
        parts.append(extra)
    return "{" + ",".join(parts) + "}" if parts else ""


def fixed(values: Iterable[str]) -> Allowed:
    allowed = frozenset(values)
    return lambda: allowed


class LabelSet:
    """A mutable allow-set (e.g. configured tool names), swapped atomically on config reload."""

    def __init__(self, values: Iterable[str] = ()) -> None:
        self._values = frozenset(values)

    def replace(self, values: Iterable[str]) -> None:
        self._values = frozenset(values)

    def __call__(self) -> frozenset[str]:
        return self._values


class _Metric:
    kind = "untyped"

    def __init__(self, name: str, help_text: str, labels: Mapping[str, Allowed]) -> None:
        self.name = name
        self.help = help_text
        self._names = tuple(labels)
        self._allowed = tuple(labels.values())
        self._lock = threading.Lock()

    def _key(self, labels: Mapping[str, str]) -> LabelKey:
        if set(labels) != set(self._names):
            raise ValueError(f"{self.name}: labels must be exactly {self._names}")
        return tuple(
            str(labels[n]) if str(labels[n]) in allowed() else OTHER
            for n, allowed in zip(self._names, self._allowed, strict=True)
        )

    def header(self) -> list[str]:
        return [f"# HELP {self.name} {self.help}", f"# TYPE {self.name} {self.kind}"]

    def render(self) -> list[str]:  # pragma: no cover - overridden
        raise NotImplementedError


class Counter(_Metric):
    kind = "counter"

    def __init__(self, name: str, help_text: str, labels: Mapping[str, Allowed]) -> None:
        super().__init__(name, help_text, labels)
        self._values: dict[LabelKey, float] = {}

    def inc(self, amount: float = 1.0, **labels: str) -> None:
        if amount < 0:
            raise ValueError("counters only go up")
        key = self._key(labels)
        with self._lock:
            self._values[key] = self._values.get(key, 0.0) + amount

    def value(self, **labels: str) -> float:
        with self._lock:
            return self._values.get(self._key(labels), 0.0)

    def items(self) -> list[tuple[dict[str, str], float]]:
        with self._lock:
            snapshot = list(self._values.items())
        return [(dict(zip(self._names, k, strict=True)), v) for k, v in snapshot]

    def render(self) -> list[str]:
        lines = self.header()
        with self._lock:
            snapshot = sorted(self._values.items())
        if not snapshot and not self._names:
            snapshot = [((), 0.0)]
        for key, value in snapshot:
            lines.append(f"{self.name}{_labels(self._names, key)} {_fmt(value)}")
        return lines


class Histogram(_Metric):
    kind = "histogram"

    def __init__(
        self, name: str, help_text: str, labels: Mapping[str, Allowed],
        buckets: tuple[float, ...] = DURATION_BUCKETS_S,
    ) -> None:
        super().__init__(name, help_text, labels)
        self.buckets = tuple(sorted(buckets))
        self._series: dict[LabelKey, list[float]] = {}  # bucket counts..., +Inf count, sum

    def observe(self, value: float, **labels: str) -> None:
        key = self._key(labels)
        with self._lock:
            series = self._series.setdefault(key, [0.0] * (len(self.buckets) + 2))
            for i, bound in enumerate(self.buckets):
                if value <= bound:
                    series[i] += 1
                    break
            else:
                series[len(self.buckets)] += 1
            series[-1] += value

    def count(self, **labels: str) -> float:
        with self._lock:
            series = self._series.get(self._key(labels))
        return sum(series[:-1]) if series else 0.0

    def render(self) -> list[str]:
        lines = self.header()
        with self._lock:
            snapshot = sorted((k, list(v)) for k, v in self._series.items())
        for key, series in snapshot:
            cumulative = 0.0
            bounds = [*self.buckets, math.inf]
            for bound, count in zip(bounds, series[:-1], strict=True):
                cumulative += count
                le = f'le="{_fmt(bound)}"'
                lines.append(f"{self.name}_bucket{_labels(self._names, key, le)} {_fmt(cumulative)}")
            lines.append(f"{self.name}_sum{_labels(self._names, key)} {_fmt(series[-1])}")
            lines.append(f"{self.name}_count{_labels(self._names, key)} {_fmt(cumulative)}")
        return lines


class Info(_Metric):
    """A gauge with exactly one series of value 1 whose label value is replaced (build/config)."""

    kind = "gauge"

    def __init__(self, name: str, help_text: str, label: str) -> None:
        super().__init__(name, help_text, {label: fixed(())})
        self._current: str | None = None
        self._number = 1.0

    def set(self, value: str, number: float = 1.0) -> None:
        """Replace the single series: label value `value`, sample value `number` (default 1)."""
        with self._lock:
            self._current = str(value)
            self._number = float(number)

    def get(self) -> str | None:
        return self._current

    def render(self) -> list[str]:
        lines = self.header()
        if self._current is not None:
            lines.append(f"{self.name}{_labels(self._names, (self._current,))} "
                         f"{_fmt(self._number)}")
        return lines


class MetricsRegistry:
    def __init__(self) -> None:
        self._metrics: dict[str, _Metric] = {}

    def _add(self, metric: _Metric) -> _Metric:
        if metric.name in self._metrics:
            raise ValueError(f"metric {metric.name} already registered")
        self._metrics[metric.name] = metric
        return metric

    def counter(self, name: str, help_text: str, **labels: Allowed) -> Counter:
        metric = self._add(Counter(name, help_text, labels))
        assert isinstance(metric, Counter)
        return metric

    def histogram(
        self, name: str, help_text: str, buckets: tuple[float, ...] = DURATION_BUCKETS_S,
        **labels: Allowed,
    ) -> Histogram:
        metric = self._add(Histogram(name, help_text, labels, buckets))
        assert isinstance(metric, Histogram)
        return metric

    def info(self, name: str, help_text: str, label: str) -> Info:
        metric = self._add(Info(name, help_text, label))
        assert isinstance(metric, Info)
        return metric

    def get(self, name: str) -> _Metric | None:
        return self._metrics.get(name)

    def render(self) -> str:
        lines: list[str] = []
        for metric in self._metrics.values():
            lines.extend(metric.render())
        return "\n".join(lines) + "\n"
