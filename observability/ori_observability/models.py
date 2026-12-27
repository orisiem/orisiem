"""Modelos de dados do módulo de observabilidade do ORI SIEM (implementação original)."""
from __future__ import annotations

import time
import uuid
from dataclasses import dataclass, field
from typing import Any, Dict, List, Mapping, Optional


class MetricType:
    COUNTER = "counter"
    GAUGE = "gauge"
    HISTOGRAM = "histogram"


class HealthStatus:
    UP = "up"
    DEGRADED = "degraded"
    DOWN = "down"
    UNKNOWN = "unknown"
    _RANK = {UP: 0, UNKNOWN: 1, DEGRADED: 2, DOWN: 3}

    @classmethod
    def worst(cls, statuses: List[str]) -> str:
        worst = cls.UP
        for status in statuses:
            if cls._RANK.get(status, 0) > cls._RANK.get(worst, 0):
                worst = status
        return worst


def new_trace_id() -> str:
    return uuid.uuid4().hex


def new_span_id() -> str:
    return uuid.uuid4().hex[:16]


@dataclass(frozen=True)
class TraceContext:
    trace_id: str
    span_id: str
    parent_span_id: Optional[str] = None
    sampled: bool = True

    @classmethod
    def root(cls, sampled: bool = True) -> "TraceContext":
        return cls(trace_id=new_trace_id(), span_id=new_span_id(), sampled=sampled)

    def child(self) -> "TraceContext":
        return TraceContext(self.trace_id, new_span_id(), self.span_id, self.sampled)


@dataclass
class Span:
    trace_id: str
    span_id: str
    name: str
    stage: str
    started_at: float
    duration_ms: float
    status: str = "ok"
    parent_span_id: Optional[str] = None
    source: Optional[str] = None
    event_id: Optional[str] = None
    error: Optional[str] = None
    attributes: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "trace_id": self.trace_id, "span_id": self.span_id,
            "parent_span_id": self.parent_span_id, "name": self.name,
            "stage": self.stage, "source": self.source, "event_id": self.event_id,
            "started_at": self.started_at, "duration_ms": self.duration_ms,
            "status": self.status, "error": self.error, "attributes": dict(self.attributes),
        }


@dataclass
class MetricSample:
    name: str
    metric_type: str
    value: float
    labels: Dict[str, str] = field(default_factory=dict)
    timestamp: float = field(default_factory=time.time)


@dataclass(frozen=True)
class SloSpec:
    name: str
    description: str
    sli: str
    target: float
    window_seconds: int = 86400
    threshold: Optional[float] = None
    params: Mapping[str, Any] = field(default_factory=dict)
    unit: str = ""


@dataclass
class SloResult:
    name: str
    description: str
    sli: str
    target: float
    achieved: Optional[float]
    status: str
    good: float
    total: float
    error_budget: float
    budget_consumed_ratio: float
    burn_rate: float
    window_seconds: int
    threshold: Optional[float]
    unit: str
    evaluated_at: float

    def to_dict(self) -> Dict[str, Any]:
        return dict(self.__dict__)


@dataclass
class AlertRule:
    rule_id: str
    kind: str
    name: str
    severity: str = "warning"
    threshold: float = 0.0
    window_seconds: int = 300
    cooldown_seconds: int = 600
    enabled: bool = True
    description: str = ""
    params: Dict[str, Any] = field(default_factory=dict)


@dataclass
class AlertEvent:
    alert_id: str
    rule_id: str
    rule_name: str
    kind: str
    severity: str
    status: str
    fired_at: float
    resolved_at: Optional[float] = None
    summary: str = ""
    value: float = 0.0
    threshold: float = 0.0
    labels: Dict[str, str] = field(default_factory=dict)
    trace_id: Optional[str] = None
    details: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return dict(self.__dict__)

    def to_ori_alert(self) -> Dict[str, Any]:
        """Converte para o payload de alerta do ORI (modelo canônico)."""
        return {
            "alert_id": self.alert_id,
            "title": f"[Observabilidade] {self.rule_name}",
            "description": self.summary,
            "severity": self.severity,
            "status": self.status,
            "source": "ori-observability",
            "rule_id": self.rule_id,
            "dedupe_key": f"{self.rule_id}:{sorted(self.labels.items())}",
            "created_at": self.fired_at,
            "resolved_at": self.resolved_at,
            "trace_id": self.trace_id,
            "labels": dict(self.labels),
            "evidence": {"value": self.value, "threshold": self.threshold, "details": self.details},
        }


@dataclass
class HealthComponent:
    name: str
    kind: str
    status: str
    detail: str = ""
    checked_at: float = field(default_factory=time.time)
    metrics: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return dict(self.__dict__)


@dataclass
class HealthSnapshot:
    status: str
    components: List[HealthComponent]
    generated_at: float

    def to_dict(self) -> Dict[str, Any]:
        return {
            "status": self.status,
            "generated_at": self.generated_at,
            "components": [c.to_dict() for c in self.components],
        }