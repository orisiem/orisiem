"""Instrumentação do pipeline: EPS por fonte, filas, descartes e spans por etapa."""
from __future__ import annotations

import collections
import random
import threading
import time
from contextlib import contextmanager
from dataclasses import dataclass, field
from typing import Any, Deque, Dict, Iterator, List, Optional, Tuple

from .config import ObservabilityConfig
from .models import Span, TraceContext, new_span_id
from .registry import MetricsRegistry
from .traces import TraceStore

STAGE_ORDER = ("collect", "ingest", "normalize", "enrich", "correlate", "alert")


class EpsMeter:
    """Taxa de eventos por segundo por fonte, em janela deslizante fixa."""

    def __init__(self, window_seconds: int = 60, clock=time.time) -> None:
        self._lock = threading.RLock()
        self._window = max(1, int(window_seconds))
        self._clock = clock
        self._buckets: Dict[str, Deque[Tuple[float, int]]] = {}
        self._last_seen: Dict[str, Optional[float]] = {}
        self._totals: Dict[str, int] = {}

    def mark(self, source: str, count: int = 1, now: Optional[float] = None) -> None:
        now = self._clock() if now is None else now
        with self._lock:
            self._prune(source, now)
            self._buckets.setdefault(source, collections.deque()).append((now, int(count)))
            self._last_seen[source] = now
            self._totals[source] = self._totals.get(source, 0) + int(count)

    def _prune(self, source: str, now: float) -> None:
        bucket = self._buckets.get(source)
        if not bucket:
            return
        limit = now - self._window
        while bucket and bucket[0][0] < limit:
            bucket.popleft()

    def rate(self, source: str, now: Optional[float] = None) -> float:
        now = self._clock() if now is None else now
        with self._lock:
            self._prune(source, now)
            total = sum(count for _, count in self._buckets.get(source, ()))
        return round(total / float(self._window), 3)

    def last_seen(self, source: str) -> Optional[float]:
        with self._lock:
            return self._last_seen.get(source)

    def total(self, source: str) -> int:
        with self._lock:
            return self._totals.get(source, 0)

    def sources(self) -> List[str]:
        with self._lock:
            return sorted(set(list(self._buckets.keys()) + list(self._last_seen.keys())))

    def stats(self, now: Optional[float] = None) -> Dict[str, Dict[str, Any]]:
        now = self._clock() if now is None else now
        with self._lock:
            return {
                source: {
                    "eps": self.rate(source, now),
                    "total": self._totals.get(source, 0),
                    "last_event_at": self._last_seen.get(source),
                }
                for source in self.sources()
            }


class QueueMonitor:
    """Profundidade e crescimento das filas internas do pipeline."""

    def __init__(self, registry: MetricsRegistry, history_max_points: int = 720,
                 clock=time.time) -> None:
        self._lock = threading.RLock()
        self._registry = registry
        self._clock = clock
        self._history: Dict[str, Deque[Tuple[float, float]]] = {}
        self._max_points = max(2, int(history_max_points))

    def record(self, queue: str, depth: float, capacity: Optional[float] = None,
               now: Optional[float] = None) -> None:
        now = self._clock() if now is None else now
        with self._lock:
            history = self._history.setdefault(queue, collections.deque(maxlen=self._max_points))
            history.append((now, float(depth)))
        self._registry.gauge("ori_pipeline_queue_depth", float(depth), {"queue": queue})
        if capacity is not None:
            self._registry.gauge("ori_pipeline_queue_capacity", float(capacity), {"queue": queue})

    def growth_per_minute(self, queue: str, window_seconds: int = 300,
                          now: Optional[float] = None) -> float:
        now = self._clock() if now is None else now
        with self._lock:
            history = list(self._history.get(queue, ()))
        points = [(ts, d) for ts, d in history if ts >= now - window_seconds]
        if len(points) < 2:
            return 0.0
        elapsed = points[-1][0] - points[0][0]
        if elapsed <= 0:
            return 0.0
        return round((points[-1][1] - points[0][1]) * 60.0 / elapsed, 3)

    def stats(self, now: Optional[float] = None) -> Dict[str, Dict[str, Any]]:
        now = self._clock() if now is None else now
        with self._lock:
            queues = list(self._history.keys())
        result: Dict[str, Dict[str, Any]] = {}
        for queue in queues:
            history = list(self._history.get(queue, ()))
            depth = history[-1][1] if history else 0.0
            capacity = None
            for labels, value in self._registry.gauge_values("ori_pipeline_queue_capacity"):
                if labels.get("queue") == queue:
                    capacity = value
            result[queue] = {
                "queue": queue, "depth": depth, "capacity": capacity,
                "fill_ratio": round(depth / capacity, 4) if capacity else None,
                "growth_per_min": self.growth_per_minute(queue, now=now),
                "samples": len(history),
            }
        return result


@dataclass
class EventTrace:
    trace_id: str
    source: str
    event_id: Optional[str]
    started_at: float
    ctx: TraceContext
    sampled: bool = True
    status: str = "running"
    finished_at: Optional[float] = None
    attributes: Dict[str, Any] = field(default_factory=dict)

    def duration_ms(self) -> float:
        end = self.finished_at if self.finished_at is not None else time.time()
        return round((end - self.started_at) * 1000.0, 3)


class PipelineProbe:
    """Ponto único de instrumentação do pipeline do ORI SIEM."""

    def __init__(self, registry: MetricsRegistry, trace_store: TraceStore,
                 eps_meter: EpsMeter, queue_monitor: QueueMonitor,
                 config: Optional[ObservabilityConfig] = None,
                 sampler: Optional[random.Random] = None) -> None:
        self.registry = registry
        self.trace_store = trace_store
        self.eps = eps_meter
        self.queues = queue_monitor
        self.config = config or ObservabilityConfig()
        self._random = sampler or random.Random()
        self._stage_help = {
            "ori_pipeline_stage_duration_ms": "Duração por etapa do pipeline em milissegundos.",
            "ori_pipeline_stage_events_total": "Eventos processados por etapa e resultado.",
        }

    def start_event(self, source: str, event_id: Optional[str] = None,
                    attributes: Optional[Dict[str, Any]] = None) -> EventTrace:
        sampled = self._random.random() < max(0.0, min(1.0, self.config.trace_sample_rate))
        ctx = TraceContext.root(sampled=sampled)
        return EventTrace(trace_id=ctx.trace_id, source=source, event_id=event_id,
                          started_at=time.time(), ctx=ctx, sampled=sampled,
                          attributes=dict(attributes or {}))

    @contextmanager
    def stage(self, event: EventTrace, stage_name: str,
              attributes: Optional[Dict[str, Any]] = None) -> Iterator[EventTrace]:
        started_at = time.time()
        t0 = time.perf_counter()
        result = "ok"
        error: Optional[str] = None
        try:
            yield event
        except BaseException as exc:  # registra e propaga
            result = "error"
            error = f"{type(exc).__name__}: {exc}"
            raise
        finally:
            duration_ms = (time.perf_counter() - t0) * 1000.0
            labels = {"stage": stage_name, "source": event.source}
            self.registry.inc("ori_pipeline_stage_events_total", 1.0,
                              {**labels, "result": result}, self._stage_help["ori_pipeline_stage_events_total"])
            self.registry.observe("ori_pipeline_stage_duration_ms", duration_ms, labels,
                                  self._stage_help["ori_pipeline_stage_duration_ms"], unit="ms")
            if result == "error":
                self.registry.inc("ori_pipeline_stage_errors_total", 1.0, labels,
                                  "Erros por etapa do pipeline.")
            if stage_name == "ingest" and result == "ok":
                self.registry.inc("ori_events_ingested_total", 1.0, {"source": event.source},
                                  "Eventos ingeridos por fonte.")
                self.eps.mark(event.source)
                self.registry.gauge("ori_source_last_event_timestamp_seconds", started_at,
                                    {"source": event.source}, "Epoch do último evento por fonte.")
                self.registry.gauge("ori_source_events_per_second", self.eps.rate(event.source),
                                    {"source": event.source}, "EPS atual por fonte.")
            if event.sampled:
                self.trace_store.record(Span(
                    trace_id=event.trace_id, span_id=new_span_id(), parent_span_id=event.ctx.span_id,
                    name=stage_name, stage=stage_name, source=event.source, event_id=event.event_id,
                    started_at=started_at, duration_ms=round(duration_ms, 3),
                    status=result, error=error, attributes=dict(attributes or {}),
                ))

    def finish_event(self, event: EventTrace, status: str = "ok",
                     detail: Optional[str] = None) -> EventTrace:
        event.finished_at = time.time()
        event.status = status
        duration_ms = event.duration_ms()
        self.registry.observe("ori_event_pipeline_duration_ms", duration_ms,
                              {"source": event.source}, "Duração total do evento no pipeline (ms).")
        self.registry.inc("ori_event_pipeline_completed_total", 1.0,
                          {"source": event.source, "status": status},
                          "Eventos concluídos no pipeline por status.")
        if event.sampled:
            self.trace_store.record(Span(
                trace_id=event.trace_id, span_id=event.ctx.span_id, parent_span_id=None,
                name="pipeline.event", stage="event", source=event.source, event_id=event.event_id,
                started_at=event.started_at, duration_ms=duration_ms, status=status,
                error=detail, attributes=dict(event.attributes),
            ))
        return event

    def record_drop(self, source: str, reason: str, count: int = 1) -> None:
        self.registry.inc("ori_events_dropped_total", float(count),
                          {"source": source, "reason": reason},
                          "Eventos descartados por fonte e motivo.")

    def record_quarantine(self, source: str, reason: str, count: int = 1) -> None:
        self.registry.inc("ori_events_quarantined_total", float(count),
                          {"source": source, "reason": reason},
                          "Eventos em quarentena por fonte e motivo.")