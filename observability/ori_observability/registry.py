"""Registro de métricas (counter, gauge, histograma) thread-safe, sem dependências."""
from __future__ import annotations

import threading
from typing import Any, Dict, List, Mapping, Optional, Tuple

from .models import MetricType

DEFAULT_BUCKETS_MS: Tuple[float, ...] = (
    5, 10, 25, 50, 100, 250, 500, 1000, 2500, 5000, 10000, 30000
)


def _labels_key(labels: Optional[Mapping[str, Any]]) -> Tuple[Tuple[str, str], ...]:
    if not labels:
        return ()
    return tuple(sorted((str(k), str(v)) for k, v in labels.items()))


def histogram_quantile(bounds: List[float], counts: List[int], total: int, q: float) -> Optional[float]:
    """Quantil aproximado por interpolação linear entre limites de bucket (cumulativos)."""
    if total <= 0 or not bounds:
        return None
    rank = q * total
    previous_count = 0
    previous_bound = 0.0
    for bound, count in zip(bounds, counts):
        if count >= rank:
            span = count - previous_count
            fraction = (rank - previous_count) / span if span > 0 else 0.0
            return round(previous_bound + (bound - previous_bound) * fraction, 3)
        previous_count = count
        previous_bound = bound
    return previous_bound


class _Series:
    __slots__ = ("labels", "value", "counts", "total_sum", "observations")

    def __init__(self, labels: Mapping[str, str]) -> None:
        self.labels = dict(labels)
        self.value = 0.0
        self.counts: Optional[List[int]] = None
        self.total_sum = 0.0
        self.observations = 0


class _Family:
    __slots__ = ("name", "metric_type", "help_text", "unit", "bounds", "series")

    def __init__(self, name: str, metric_type: str, help_text: str = "",
                 unit: str = "", bounds: Optional[Tuple[float, ...]] = None) -> None:
        self.name = name
        self.metric_type = metric_type
        self.help_text = help_text
        self.unit = unit
        if bounds:
            self.bounds: Optional[Tuple[float, ...]] = tuple(bounds)
        elif metric_type == MetricType.HISTOGRAM:
            self.bounds = DEFAULT_BUCKETS_MS
        else:
            self.bounds = None
        self.series: Dict[Tuple[Tuple[str, str], ...], _Series] = {}

    def series_for(self, labels: Optional[Mapping[str, Any]], max_series: int) -> Optional[_Series]:
        key = _labels_key(labels)
        found = self.series.get(key)
        if found is not None:
            return found
        if len(self.series) >= max_series:
            return None
        created = _Series(labels or {})
        if self.metric_type == MetricType.HISTOGRAM:
            created.counts = [0] * len(self.bounds or ())
        self.series[key] = created
        return created


class MetricsRegistry:
    """Registro central de métricas do ORI SIEM."""

    def __init__(self, max_series_per_metric: int = 2000) -> None:
        self._lock = threading.RLock()
        self._families: Dict[str, _Family] = {}
        self._max_series = max(1, int(max_series_per_metric))
        self._series_dropped: Dict[str, int] = {}

    # ------------------------------------------------------------------ escrita
    def inc(self, name: str, value: float = 1.0, labels: Optional[Mapping[str, Any]] = None,
            help_text: str = "", unit: str = "") -> None:
        self._write(name, MetricType.COUNTER, float(value), labels, help_text, unit, absolute=False)

    def gauge(self, name: str, value: float, labels: Optional[Mapping[str, Any]] = None,
              help_text: str = "", unit: str = "") -> None:
        self._write(name, MetricType.GAUGE, float(value), labels, help_text, unit, absolute=True)

    def observe(self, name: str, value: float, labels: Optional[Mapping[str, Any]] = None,
                help_text: str = "", unit: str = "",
                bounds: Optional[Tuple[float, ...]] = None) -> None:
        self._write(name, MetricType.HISTOGRAM, float(value), labels, help_text, unit,
                    absolute=False, bounds=bounds)

    def _write(self, name: str, metric_type: str, value: float,
               labels: Optional[Mapping[str, Any]], help_text: str, unit: str,
               absolute: bool, bounds: Optional[Tuple[float, ...]] = None) -> None:
        with self._lock:
            family = self._families.get(name)
            if family is None:
                family = _Family(name, metric_type, help_text, unit, bounds)
                self._families[name] = family
            series = family.series_for(labels, self._max_series)
            if series is None:
                self._series_dropped[name] = self._series_dropped.get(name, 0) + 1
                return
            if metric_type == MetricType.HISTOGRAM:
                series.observations += 1
                series.total_sum += value
                for index, bound in enumerate(family.bounds or ()):
                    if value <= bound:
                        series.counts[index] += 1
            elif metric_type == MetricType.COUNTER:
                series.value += value
            elif absolute:
                series.value = value
            else:
                series.value += value

    # ------------------------------------------------------------------ leitura
    def counter_values(self, name: str) -> List[Tuple[Dict[str, str], float]]:
        return self._scalar_values(name, MetricType.COUNTER)

    def gauge_values(self, name: str) -> List[Tuple[Dict[str, str], float]]:
        return self._scalar_values(name, MetricType.GAUGE)

    def _scalar_values(self, name: str, metric_type: str) -> List[Tuple[Dict[str, str], float]]:
        with self._lock:
            family = self._families.get(name)
            if family is None or family.metric_type != metric_type:
                return []
            return [(dict(s.labels), float(s.value)) for s in family.series.values()]

    def histogram_values(self, name: str) -> List[Tuple[Dict[str, str], Dict[str, Any]]]:
        result: List[Tuple[Dict[str, str], Dict[str, Any]]] = []
        with self._lock:
            family = self._families.get(name)
            if family is None or family.metric_type != MetricType.HISTOGRAM:
                return result
            bounds = list(family.bounds or ())
            for series in family.series.values():
                counts = list(series.counts or [])
                total = series.observations
                result.append((dict(series.labels), {
                    "count": total, "sum": series.total_sum, "bounds": bounds, "counts": counts,
                    "p50": histogram_quantile(bounds, counts, total, 0.50),
                    "p95": histogram_quantile(bounds, counts, total, 0.95),
                    "p99": histogram_quantile(bounds, counts, total, 0.99),
                }))
        return result

    def value(self, name: str, labels: Optional[Mapping[str, Any]] = None) -> float:
        with self._lock:
            family = self._families.get(name)
            if family is None:
                return 0.0
            series = family.series.get(_labels_key(labels))
            return float(series.value) if series else 0.0

    def families_snapshot(self) -> List[Dict[str, Any]]:
        with self._lock:
            snapshot: List[Dict[str, Any]] = []
            for name in sorted(self._families):
                family = self._families[name]
                series_list = []
                for key in sorted(family.series):
                    series = family.series[key]
                    series_list.append({
                        "labels": dict(series.labels),
                        "value": float(series.value),
                        "counts": list(series.counts) if series.counts is not None else None,
                        "sum": series.total_sum,
                        "count": series.observations,
                    })
                snapshot.append({
                    "name": family.name, "type": family.metric_type,
                    "help": family.help_text, "unit": family.unit,
                    "bounds": list(family.bounds) if family.bounds else [],
                    "series": series_list,
                })
            if self._series_dropped:
                snapshot.append({
                    "name": "ori_metrics_series_dropped_total", "type": MetricType.COUNTER,
                    "help": "Séries descartadas por limite de cardinalidade.",
                    "unit": "", "bounds": [],
                    "series": [
                        {"labels": {"metric": k}, "value": float(v), "counts": None,
                         "sum": 0.0, "count": 0}
                        for k, v in sorted(self._series_dropped.items())
                    ],
                })
            return snapshot

    def series_count(self) -> int:
        with self._lock:
            return sum(len(f.series) for f in self._families.values())

    def family_count(self) -> int:
        with self._lock:
            return len(self._families)

    def reset(self) -> None:
        with self._lock:
            self._families.clear()
            self._series_dropped.clear()