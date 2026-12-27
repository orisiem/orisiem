"""Fachada do módulo de observabilidade: integra métricas, traces, SLOs, saúde e alertas."""
from __future__ import annotations

import threading
import time
from typing import Any, Callable, Dict, List, Optional, Tuple

from .alerts import (ObservabilityAlertEngine, ObservabilityState, default_rules)
from .config import ObservabilityConfig
from .exporters import otlp as otlp_exporter
from .exporters import prometheus as prometheus_exporter
from .health import HealthCollector
from .models import HealthStatus
from .probe import EpsMeter, EventTrace, PipelineProbe, QueueMonitor
from .registry import MetricsRegistry, histogram_quantile
from .slo import MttrTracker, SloEngine
from .traces import TraceStore


class ObservabilityHub:
    def __init__(self, config: Optional[ObservabilityConfig] = None,
                 alert_sinks: Optional[List[Any]] = None) -> None:
        self.config = config or ObservabilityConfig()
        self.registry = MetricsRegistry(self.config.metrics_max_series_per_metric)
        self.trace_store = TraceStore(self.config.trace_max_items,
                                      self.config.trace_retention_seconds)
        self.eps = EpsMeter(self.config.eps_window_seconds)
        self.queues = QueueMonitor(self.registry, self.config.history_max_points)
        self.probe = PipelineProbe(self.registry, self.trace_store, self.eps,
                                   self.queues, self.config)
        self.health = HealthCollector(self.registry, self.config)
        self.mttr = MttrTracker()
        self.slos = SloEngine(self.registry, self.mttr)
        self.alerts = ObservabilityAlertEngine(rules=default_rules(self.config),
                                               sinks=alert_sinks)
        self._declared_sources: Dict[str, float] = {}
        self._lock = threading.RLock()
        self._started_at = time.time()

    # ---------------------------------------------------------------- fontes
    def declare_source(self, source: str, now: Optional[float] = None) -> None:
        with self._lock:
            self._declared_sources.setdefault(source, now or time.time())

    # ---------------------------------------------------------------- pipeline
    def start_event(self, source: str, event_id: Optional[str] = None,
                    attributes: Optional[Dict[str, Any]] = None) -> EventTrace:
        self.declare_source(source)
        return self.probe.start_event(source, event_id, attributes)

    def stage(self, event: EventTrace, stage_name: str,
              attributes: Optional[Dict[str, Any]] = None):
        return self.probe.stage(event, stage_name, attributes)

    def finish_event(self, event: EventTrace, status: str = "ok",
                     detail: Optional[str] = None) -> EventTrace:
        return self.probe.finish_event(event, status, detail)

    def record_queue(self, queue: str, depth: float, capacity: Optional[float] = None) -> None:
        self.queues.record(queue, depth, capacity)

    def record_drop(self, source: str, reason: str, count: int = 1) -> None:
        self.probe.record_drop(source, reason, count)

    def record_quarantine(self, source: str, reason: str, count: int = 1) -> None:
        self.probe.record_quarantine(source, reason, count)

    # ---------------------------------------------------------------- saúde
    def register_service_probe(self, name: str, probe: Callable[[], Tuple[str, str]]) -> None:
        self.health.register_probe(name, probe)

    def set_connector_status(self, source: str, status: str, detail: str = "",
                             last_event_at: Optional[float] = None) -> None:
        eps = self.eps.rate(source)
        self.health.set_connector(source, status, detail, last_event_at, eps)

    def check_health(self, now: Optional[float] = None) -> Dict[str, Any]:
        snapshot = self.health.snapshot(now)
        return snapshot.to_dict()

    # ---------------------------------------------------------------- estado
    def _build_state(self, now: float) -> ObservabilityState:
        with self._lock:
            declared = dict(self._declared_sources)
        eps_stats = self.eps.stats(now)
        sources: Dict[str, Dict[str, Any]] = {}
        for source in sorted(set(list(eps_stats.keys()) + list(declared.keys()))):
            stat = eps_stats.get(source, {})
            sources[source] = {
                "eps": stat.get("eps", 0.0), "total": stat.get("total", 0),
                "last_event_at": stat.get("last_event_at"),
                "declared_at": declared.get(source),
            }
        drops: Dict[str, Dict[str, Any]] = {}
        ingested: Dict[str, float] = {labels.get("source", "unknown"): value
                                      for labels, value in self.registry.counter_values("ori_events_ingested_total")}
        per_source: Dict[str, Dict[str, float]] = {}
        for labels, value in self.registry.counter_values("ori_events_dropped_total"):
            per_source.setdefault(labels.get("source", "unknown"), {})[labels.get("reason", "unknown")] = value
        for source, reasons in per_source.items():
            dropped = sum(reasons.values())
            base = ingested.get(source, 0.0) + dropped
            drops[source] = {"ratio": dropped / base if base > 0 else 0.0,
                             "dropped": dropped, "by_reason": reasons}
        stage_errors: Dict[str, float] = {}
        stage_totals: Dict[str, float] = {}
        stage_failures: Dict[str, float] = {}
        for labels, value in self.registry.counter_values("ori_pipeline_stage_events_total"):
            stage = labels.get("stage", "unknown")
            stage_totals[stage] = stage_totals.get(stage, 0.0) + value
            if labels.get("result") != "ok":
                stage_failures[stage] = stage_failures.get(stage, 0.0) + value
        for stage, total in stage_totals.items():
            stage_errors[stage] = round(stage_failures.get(stage, 0.0) / total, 6) if total else 0.0
        resources = self.health.sample_resources(now=now)
        slo_dicts = [r.to_dict() for r in self.slos.evaluate(now)]
        return ObservabilityState(
            sources=sources, queues=self.queues.stats(now), drops=drops,
            stage_error_rate=stage_errors, resources=resources, slos=slo_dicts,
        )

    def _stage_latency(self) -> Dict[str, Dict[str, Any]]:
        aggregated: Dict[str, Dict[str, Any]] = {}
        for labels, stats in self.registry.histogram_values("ori_pipeline_stage_duration_ms"):
            stage = labels.get("stage", "unknown")
            entry = aggregated.setdefault(stage, {"count": 0, "sum": 0.0,
                                                  "bounds": stats["bounds"],
                                                  "counts": [0] * len(stats["bounds"])})
            entry["count"] += stats["count"]
            entry["sum"] += stats["sum"]
            for index, value in enumerate(stats["counts"]):
                entry["counts"][index] += value
        out: Dict[str, Dict[str, Any]] = {}
        for stage, entry in aggregated.items():
            out[stage] = {
                "count": entry["count"],
                "p50": histogram_quantile(entry["bounds"], entry["counts"], entry["count"], 0.50),
                "p95": histogram_quantile(entry["bounds"], entry["counts"], entry["count"], 0.95),
                "p99": histogram_quantile(entry["bounds"], entry["counts"], entry["count"], 0.99),
            }
        return out

    def _source_status(self, last_event_at: Optional[float], now: float) -> str:
        if last_event_at is None:
            return "no_data"
        return "ok" if (now - last_event_at) <= 120.0 else "stalled"

    def evaluate(self, now: Optional[float] = None) -> Dict[str, Any]:
        now = time.time() if now is None else now
        self.trace_store.purge(now)
        state = self._build_state(now)
        events = self.alerts.evaluate(state, now)
        health = self.health.last_snapshot
        overall = health.status if health else HealthStatus.UNKNOWN
        quarantine: List[Dict[str, Any]] = [
            {"source": labels.get("source"), "reason": labels.get("reason"), "count": value}
            for labels, value in self.registry.counter_values("ori_events_quarantined_total")
        ]
        slo_counts = {"ok": 0, "warning": 0, "breach": 0, "no_data": 0}
        for item in state.slos:
            slo_counts[item["status"]] = slo_counts.get(item["status"], 0) + 1
        return {
            "generated_at": now,
            "service": self.config.service_name,
            "environment": self.config.environment,
            "version": self.config.version,
            "status": overall,
            "uptime_seconds": round(now - self._started_at, 1),
            "health": health.to_dict() if health else {"status": overall, "components": []},
            "pipeline": {
                "eps_total": round(sum(s["eps"] for s in state.sources.values()), 3),
                "sources": [
                    {"source": name, "eps": stat["eps"], "total": stat["total"],
                     "last_event_at": stat["last_event_at"],
                     "status": self._source_status(stat["last_event_at"], now)}
                    for name, stat in state.sources.items()
                ],
                "queues": list(state.queues.values()),
                "drops": [{"source": s, **d} for s, d in state.drops.items()],
                "quarantine": quarantine,
                "stage_error_rate": state.stage_error_rate,
                "stage_latency_ms": self._stage_latency(),
            },
            "slos": state.slos,
            "slo_summary": slo_counts,
            "alerts": {"active": self.alerts.active_alerts(),
                       "recent": self.alerts.recent_events(20)},
            "traces": {"count": self.trace_store.count(),
                       "recent": self.trace_store.recent(20)},
            "metrics": {"families": self.registry.family_count(),
                        "series": self.registry.series_count()},
            "events": [event.to_dict() for event in events],
        }

    # ---------------------------------------------------------------- exportação
    def prometheus_text(self) -> str:
        return prometheus_exporter.render(self.registry)

    def otlp_metrics(self) -> Dict[str, Any]:
        return otlp_exporter.build_metrics_payload(
            self.registry, self.config.service_name, self.config.version,
            self.config.environment, start_ns=int(self._started_at * 1e9))

    def otlp_traces(self, limit: int = 200) -> Dict[str, Any]:
        return otlp_exporter.build_traces_payload(
            self.trace_store.spans(limit), self.config.service_name,
            self.config.version, self.config.environment)

    def healthz(self) -> Dict[str, Any]:
        return self.check_health()

    def slo_report(self) -> Dict[str, Any]:
        return self.slos.report()

    def traces(self, limit: int = 25) -> List[Dict[str, Any]]:
        return self.trace_store.recent(limit)

    def alert_events(self, limit: int = 50) -> List[Dict[str, Any]]:
        return self.alerts.recent_events(limit)

    def active_alerts(self) -> List[Dict[str, Any]]:
        return self.alerts.active_alerts()