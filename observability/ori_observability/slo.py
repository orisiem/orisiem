"""SLI/SLO, orçamento de erro e MTTR operacional."""
from __future__ import annotations

import collections
import threading
import time
from typing import Any, Deque, Dict, List, Optional, Tuple

from .models import SloResult, SloSpec
from .registry import MetricsRegistry


class MttrTracker:
    def __init__(self, max_records: int = 5000, clock=time.time) -> None:
        self._lock = threading.RLock()
        self._open: Dict[str, Dict[str, Any]] = {}
        self._resolved: Deque[Dict[str, Any]] = collections.deque(maxlen=max_records)
        self._clock = clock

    def open_alert(self, alert_id: str, opened_at: Optional[float] = None,
                   severity: str = "warning") -> None:
        timestamp = self._clock() if opened_at is None else opened_at
        with self._lock:
            self._open[alert_id] = {"alert_id": alert_id, "opened_at": timestamp,
                                    "severity": severity}

    def resolve_alert(self, alert_id: str,
                      resolved_at: Optional[float] = None) -> Optional[Dict[str, Any]]:
        timestamp = self._clock() if resolved_at is None else resolved_at
        with self._lock:
            item = self._open.pop(alert_id, None)
            if item is None:
                return None
            record = dict(item, resolved_at=timestamp,
                          mttr_seconds=max(0.0, timestamp - item["opened_at"]))
            self._resolved.append(record)
            return record

    def records(self, window_seconds: Optional[int] = None,
                now: Optional[float] = None) -> List[Dict[str, Any]]:
        now = self._clock() if now is None else now
        with self._lock:
            items = list(self._resolved)
        if window_seconds:
            items = [r for r in items if r["resolved_at"] >= now - window_seconds]
        return items

    def mean_seconds(self, window_seconds: Optional[int] = None,
                     now: Optional[float] = None) -> Optional[float]:
        items = self.records(window_seconds, now)
        if not items:
            return None
        return round(sum(r["mttr_seconds"] for r in items) / len(items), 3)

    def within_ratio(self, threshold_seconds: float, window_seconds: Optional[int] = None,
                     now: Optional[float] = None) -> Tuple[float, float]:
        items = self.records(window_seconds, now)
        good = float(sum(1 for r in items if r["mttr_seconds"] <= threshold_seconds))
        return good, float(len(items))


# ---------------------------------------------------------------- SLIs
def sli_availability(registry: MetricsRegistry) -> Tuple[float, float]:
    good = total = 0.0
    for labels, value in registry.counter_values("ori_platform_health_checks_total"):
        total += value
        if labels.get("result") == "up":
            good += value
    return good, total


def sli_stage_success(registry: MetricsRegistry, stage: Optional[str] = None,
                      source: Optional[str] = None) -> Tuple[float, float]:
    good = total = 0.0
    for labels, value in registry.counter_values("ori_pipeline_stage_events_total"):
        if stage and labels.get("stage") != stage:
            continue
        if source and labels.get("source") != source:
            continue
        total += value
        if labels.get("result") == "ok":
            good += value
    return good, total


def _count_le(stats: Dict[str, Any], threshold_ms: float) -> float:
    cumulative = 0.0
    for bound, count in zip(stats.get("bounds", []), stats.get("counts", [])):
        if bound <= threshold_ms:
            cumulative = float(count)
        else:
            break
    return cumulative


def sli_latency_within(registry: MetricsRegistry, threshold_ms: float,
                       stage: Optional[str] = None,
                       source: Optional[str] = None) -> Tuple[float, float]:
    good = total = 0.0
    for labels, stats in registry.histogram_values("ori_pipeline_stage_duration_ms"):
        if stage and labels.get("stage") != stage:
            continue
        if source and labels.get("source") != source:
            continue
        total += float(stats["count"])
        good += _count_le(stats, threshold_ms)
    return good, total


DEFAULT_SPECS: Tuple[SloSpec, ...] = (
    SloSpec("ori_availability", "Disponibilidade do plano de controle do ORI SIEM",
            "availability", 0.995, 2592000),
    SloSpec("ori_ingest_latency", "Latência de ingestão abaixo de 5 s",
            "latency_within", 0.95, 86400, threshold=5000.0,
            params={"stage": "ingest"}, unit="ms"),
    SloSpec("ori_normalize_success", "Taxa de sucesso da normalização >= 99%",
            "stage_success", 0.99, 86400, params={"stage": "normalize"}),
    SloSpec("ori_correlate_latency", "Latência de correlação abaixo de 10 s",
            "latency_within", 0.95, 86400, threshold=10000.0,
            params={"stage": "correlate"}, unit="ms"),
    SloSpec("ori_mttr", "Alertas encerrados em até 30 minutos",
            "mttr_within", 0.90, 604800, threshold=1800.0, unit="s"),
)


class SloEngine:
    def __init__(self, registry: MetricsRegistry, mttr: Optional[MttrTracker] = None,
                 specs: Optional[List[SloSpec]] = None, clock=time.time) -> None:
        self.registry = registry
        self.mttr = mttr or MttrTracker()
        self.specs = list(specs) if specs is not None else list(DEFAULT_SPECS)
        self._clock = clock

    def _sli(self, spec: SloSpec, now: float) -> Tuple[float, float]:
        if spec.sli == "availability":
            return sli_availability(self.registry)
        if spec.sli == "stage_success":
            return sli_stage_success(self.registry, spec.params.get("stage"),
                                     spec.params.get("source"))
        if spec.sli == "latency_within":
            return sli_latency_within(self.registry, float(spec.threshold or 0.0),
                                      spec.params.get("stage"), spec.params.get("source"))
        if spec.sli == "mttr_within":
            return self.mttr.within_ratio(float(spec.threshold or 0.0),
                                          spec.window_seconds, now)
        raise ValueError(f"SLI desconhecido: {spec.sli}")

    def evaluate(self, now: Optional[float] = None) -> List[SloResult]:
        now = self._clock() if now is None else now
        results: List[SloResult] = []
        for spec in self.specs:
            good, total = self._sli(spec, now)
            budget = max(1e-9, 1.0 - spec.target)
            if total <= 0:
                achieved, status, consumed, burn = None, "no_data", 0.0, 0.0
            else:
                achieved = good / total
                failure = 1.0 - achieved
                consumed = failure / budget
                burn = consumed
                if consumed >= 1.0 + 1e-9:
                    status = "breach"
                elif consumed >= 0.75:
                    status = "warning"
                else:
                    status = "ok"
            results.append(SloResult(
                name=spec.name, description=spec.description, sli=spec.sli,
                target=spec.target, achieved=round(achieved, 6) if achieved is not None else None,
                status=status, good=round(good, 3), total=round(total, 3),
                error_budget=round(budget, 6), budget_consumed_ratio=round(consumed, 4),
                burn_rate=round(burn, 4), window_seconds=spec.window_seconds,
                threshold=spec.threshold, unit=spec.unit, evaluated_at=now,
            ))
        return results

    def report(self, now: Optional[float] = None) -> Dict[str, Any]:
        results = self.evaluate(now)
        counts: Dict[str, int] = {"ok": 0, "warning": 0, "breach": 0, "no_data": 0}
        for item in results:
            counts[item.status] = counts.get(item.status, 0) + 1
        return {
            "generated_at": now if now is not None else self._clock(),
            "slos": [r.to_dict() for r in results],
            "summary": counts,
            "mttr_seconds": self.mttr.mean_seconds(604800, now),
        }