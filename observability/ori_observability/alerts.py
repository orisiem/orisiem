"""Alertas de observabilidade sobre o próprio pipeline, com dedupe e cooldown."""
from __future__ import annotations

import collections
import threading
import time
import uuid
from dataclasses import dataclass, field
from typing import Any, Callable, Deque, Dict, List, Optional, Tuple

from .config import ObservabilityConfig
from .models import AlertEvent, AlertRule


@dataclass
class ObservabilityState:
    sources: Dict[str, Dict[str, Any]] = field(default_factory=dict)
    queues: Dict[str, Dict[str, Any]] = field(default_factory=dict)
    drops: Dict[str, Dict[str, Any]] = field(default_factory=dict)
    stage_error_rate: Dict[str, float] = field(default_factory=dict)
    resources: Dict[str, float] = field(default_factory=dict)
    slos: List[Dict[str, Any]] = field(default_factory=list)


class InMemorySink:
    def __init__(self, max_items: int = 500) -> None:
        self.events: Deque[Dict[str, Any]] = collections.deque(maxlen=max_items)

    def emit(self, event: AlertEvent) -> None:
        self.events.append(event.to_dict())


class CallableSink:
    def __init__(self, callback: Callable[[AlertEvent], Any]) -> None:
        self._callback = callback

    def emit(self, event: AlertEvent) -> None:
        self._callback(event)


class OriAlertBridge:
    """Publica o alerta de observabilidade no pipeline de alertas do próprio ORI."""

    def __init__(self, publisher: Callable[[Dict[str, Any]], Any]) -> None:
        self._publisher = publisher
        self.published: List[Dict[str, Any]] = []

    def emit(self, event: AlertEvent) -> None:
        payload = event.to_ori_alert()
        self.published.append(payload)
        self._publisher(payload)


def default_rules(config: Optional[ObservabilityConfig] = None) -> List[AlertRule]:
    cooldown = config.alert_cooldown_seconds if config else 600
    return [
        AlertRule(rule_id="OBS-001", kind="source_stalled",
                  name="Fonte sem eventos (pipeline parado)", severity="warning",
                  threshold=120.0, window_seconds=120, cooldown_seconds=cooldown,
                  description="Dispara quando uma fonte declarada não envia eventos dentro do limite."),
        AlertRule(rule_id="OBS-002", kind="queue_growing",
                  name="Fila de ingestão crescendo", severity="warning",
                  threshold=100.0, window_seconds=300, cooldown_seconds=cooldown,
                  description="Crescimento da fila por minuto acima do limite ou profundidade máxima.",
                  params={"depth_threshold": 5000.0}),
        AlertRule(rule_id="OBS-003", kind="discard_rate",
                  name="Descarte acima do limite", severity="critical",
                  threshold=0.02, window_seconds=300, cooldown_seconds=cooldown,
                  description="Proporção de eventos descartados acima do limite."),
        AlertRule(rule_id="OBS-004", kind="stage_error_rate",
                  name="Erro por etapa do pipeline", severity="critical",
                  threshold=0.05, window_seconds=300, cooldown_seconds=cooldown,
                  description="Taxa de erro em uma etapa do pipeline acima do limite."),
        AlertRule(rule_id="OBS-005", kind="resource_threshold",
                  name="Recurso crítico acima do limite", severity="warning",
                  threshold=90.0, window_seconds=60, cooldown_seconds=cooldown,
                  description="CPU, memória ou disco do host acima do limite.",
                  params={"metric": "disk_percent"}),
        AlertRule(rule_id="OBS-006", kind="slo_breach",
                  name="SLO em breach (orçamento de erro esgotado)", severity="critical",
                  threshold=1.0, window_seconds=86400, cooldown_seconds=cooldown,
                  description="Um SLO consumiu 100% ou mais do orçamento de erro."),
    ]


class ObservabilityAlertEngine:
    def __init__(self, rules: Optional[List[AlertRule]] = None,
                 sinks: Optional[List[Any]] = None, clock=time.time) -> None:
        self._lock = threading.RLock()
        self._rules: Dict[str, AlertRule] = {r.rule_id: r for r in (rules or default_rules())}
        self._sinks: List[Any] = list(sinks or [])
        self._active: Dict[Tuple[str, Tuple[Tuple[str, str], ...]], AlertEvent] = {}
        self._last_fired: Dict[Tuple[str, Tuple[Tuple[str, str], ...]], float] = {}
        self._history: Deque[AlertEvent] = collections.deque(maxlen=500)
        self._clock = clock

    # ---------------------------------------------------------------- API
    def add_rule(self, rule: AlertRule) -> None:
        with self._lock:
            self._rules[rule.rule_id] = rule

    def remove_rule(self, rule_id: str) -> None:
        with self._lock:
            self._rules.pop(rule_id, None)

    def add_sink(self, sink: Any) -> None:
        with self._lock:
            self._sinks.append(sink)

    def rules(self) -> List[AlertRule]:
        with self._lock:
            return list(self._rules.values())

    def active_alerts(self) -> List[Dict[str, Any]]:
        with self._lock:
            return [event.to_dict() for event in self._active.values()]

    def recent_events(self, limit: int = 50) -> List[Dict[str, Any]]:
        with self._lock:
            return [event.to_dict() for event in list(self._history)[-max(1, int(limit)):]][::-1]

    # ---------------------------------------------------------------- avaliação
    def evaluate(self, state: ObservabilityState,
                 now: Optional[float] = None) -> List[AlertEvent]:
        """Avalia as regras; dispara, mantém (dedupe) e resolve alertas.

        Um alerta ativo é resolvido quando a condição cessa — seja porque o
        candidato voltou a não disparar, seja porque a condição desapareceu do
        estado (nenhum candidato emitido para aquela regra/labels).
        """
        now = self._clock() if now is None else now
        emitted: List[AlertEvent] = []
        seen: set = set()
        with self._lock:
            rules = [r for r in self._rules.values() if r.enabled]
        for rule in rules:
            for labels, value, firing, summary, details in self._candidates(rule, state, now):
                key = (rule.rule_id, tuple(sorted(labels.items())))
                seen.add(key)
                with self._lock:
                    current = self._active.get(key)
                if firing:
                    if current is not None:
                        with self._lock:
                            current.value = value
                        continue
                    with self._lock:
                        if now - self._last_fired.get(key, 0.0) < rule.cooldown_seconds:
                            continue
                        event = AlertEvent(
                            alert_id=f"{rule.rule_id}-{uuid.uuid4().hex[:8]}", rule_id=rule.rule_id,
                            rule_name=rule.name, kind=rule.kind, severity=rule.severity,
                            status="firing", fired_at=now, summary=summary, value=value,
                            threshold=rule.threshold, labels=labels,
                            trace_id=details.get("trace_id"), details=details,
                        )
                        self._active[key] = event
                        self._last_fired[key] = now
                        self._history.append(event)
                    emitted.append(event)
                    self._emit(event)
                elif current is not None:
                    emitted.append(self._resolve(key, rule, current, now, labels, value, details))

        # Resolução de alertas cuja condição deixou de existir no estado avaliado.
        with self._lock:
            stale = [(k, ev) for k, ev in list(self._active.items()) if k not in seen]
        for key, current in stale:
            rule = next((r for r in rules if r.rule_id == current.rule_id), None)
            if rule is None:
                continue
            emitted.append(self._resolve(key, rule, current, now,
                                         dict(current.labels), current.value,
                                         dict(current.details)))
        return emitted

    def _resolve(self, key: Tuple[str, Tuple[Tuple[str, str], ...]], rule: AlertRule,
                 current: AlertEvent, now: float, labels: Dict[str, str],
                 value: float, details: Dict[str, Any]) -> AlertEvent:
        resolved = AlertEvent(
            alert_id=f"{rule.rule_id}-{uuid.uuid4().hex[:8]}", rule_id=rule.rule_id,
            rule_name=rule.name, kind=rule.kind, severity=rule.severity,
            status="resolved", fired_at=current.fired_at, resolved_at=now,
            summary=f"Resolvido: {rule.name}", value=value,
            threshold=rule.threshold, labels=labels, details=details,
        )
        with self._lock:
            current.status = "resolved"
            current.resolved_at = now
            self._active.pop(key, None)
            self._history.append(resolved)
        self._emit(resolved)
        return resolved

    def _emit(self, event: AlertEvent) -> None:
        with self._lock:
            sinks = list(self._sinks)
        for sink in sinks:
            try:
                sink.emit(event)
            except Exception:  # sink com defeito não interrompe a avaliação
                continue

    # ---------------------------------------------------------------- regras
    def _candidates(self, rule: AlertRule, state: ObservabilityState,
                    now: float) -> List[Tuple[Dict[str, str], float, bool, str, Dict[str, Any]]]:
        out: List[Tuple[Dict[str, str], float, bool, str, Dict[str, Any]]] = []
        kind = rule.kind
        if kind == "source_stalled":
            limit = rule.threshold or 120.0
            for source, stat in state.sources.items():
                last = stat.get("last_event_at")
                declared = stat.get("declared_at") or now
                reference = last if last is not None else declared
                silent = max(0.0, now - reference)
                firing = silent > limit
                out.append((
                    {"source": source}, round(silent, 3), firing,
                    f"Fonte '{source}' sem eventos há {int(silent)} s (limite {int(limit)} s).",
                    {"eps": stat.get("eps", 0.0), "last_event_at": last},
                ))
        elif kind == "queue_growing":
            depth_threshold = float(rule.params.get("depth_threshold", 0.0) or 0.0)
            for queue, stat in state.queues.items():
                growth = float(stat.get("growth_per_min", 0.0))
                depth = float(stat.get("depth", 0.0))
                firing = growth > rule.threshold or (depth_threshold > 0 and depth > depth_threshold)
                out.append((
                    {"queue": queue}, round(growth, 3), firing,
                    f"Fila '{queue}' com profundidade {depth:.0f} e crescimento {growth:.1f}/min.",
                    {"depth": depth, "growth_per_min": growth, "capacity": stat.get("capacity")},
                ))
        elif kind == "discard_rate":
            for source, stat in state.drops.items():
                ratio = float(stat.get("ratio", 0.0))
                out.append((
                    {"source": source}, round(ratio, 4), ratio > rule.threshold,
                    f"Descarte de {ratio * 100:.2f}% dos eventos da fonte '{source}' "
                    f"(limite {rule.threshold * 100:.2f}%).",
                    {"dropped": stat.get("dropped", 0.0), "by_reason": stat.get("by_reason", {})},
                ))
        elif kind == "stage_error_rate":
            for stage, rate in state.stage_error_rate.items():
                out.append((
                    {"stage": stage}, round(float(rate), 4), float(rate) > rule.threshold,
                    f"Etapa '{stage}' com taxa de erro {float(rate) * 100:.2f}% "
                    f"(limite {rule.threshold * 100:.2f}%).",
                    {},
                ))
        elif kind == "resource_threshold":
            metric = rule.params.get("metric", "disk_percent")
            if metric in state.resources:
                value = float(state.resources[metric])
                out.append((
                    {"metric": metric}, value, value > rule.threshold,
                    f"Recurso '{metric}' em {value:.1f}% (limite {rule.threshold:.1f}%).",
                    {},
                ))
        elif kind == "slo_breach":
            for slo in state.slos:
                consumed = float(slo.get("budget_consumed_ratio", 0.0))
                firing = slo.get("status") == "breach" and consumed >= rule.threshold
                out.append((
                    {"slo": slo.get("name", "unknown")}, consumed, firing,
                    f"SLO '{slo.get('name')}' em breach: {consumed * 100:.0f}% do orçamento consumido.",
                    {"achieved": slo.get("achieved"), "target": slo.get("target")},
                ))
        return out