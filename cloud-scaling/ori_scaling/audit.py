"""Trilha de auditoria: toda decisão registrada com o motivo (métrica que disparou)."""
from __future__ import annotations

import json
from dataclasses import asdict, dataclass, field
from typing import Any, Dict, List, Optional

from .models import utcnow


@dataclass
class AuditEvent:
    timestamp: str
    kind: str                      # decision | approval | denial | manual
    decision_id: str
    action: str
    summary: str
    payload: Dict[str, Any] = field(default_factory=dict)
    actor: str = ""

    def to_json(self) -> str:
        return json.dumps(asdict(self), ensure_ascii=False, sort_keys=True, default=str)


class AuditLog:
    """Log append-only em memória, com descarga opcional em JSON Lines."""

    def __init__(self, sink_path: Optional[str] = None):
        self._events: List[AuditEvent] = []
        self._sink_path = sink_path

    # ------------------------------------------------------------------ escrita
    def append(self, event: AuditEvent) -> AuditEvent:
        self._events.append(event)
        if self._sink_path:
            with open(self._sink_path, "a", encoding="utf-8") as fh:
                fh.write(event.to_json() + "\n")
        return event

    def record_decision(self, decision) -> AuditEvent:
        payload = {
            "metrics": sorted({r.metric for r in decision.reasons}),
            "reasons": [r.to_dict() for r in decision.reasons],
            "changes": [c.to_dict() for c in decision.changes],
            "cost": {"before": decision.cost_before, "after": decision.cost_after,
                     "cap": decision.cost_cap, "currency": decision.currency},
            "decision": decision.to_dict(),
        }
        return self.append(AuditEvent(
            timestamp=decision.timestamp.isoformat(), kind="decision",
            decision_id=decision.decision_id, action=decision.action.value,
            summary=self._summarize(decision), payload=payload))

    def record_approval(self, decision, approver: str, note: str = "") -> AuditEvent:
        return self.append(AuditEvent(
            timestamp=utcnow().isoformat(), kind="approval",
            decision_id=decision.decision_id, action=decision.action.value,
            summary=f"aprovação humana de {decision.action.value} por {approver}",
            payload={"changes": [c.to_dict() for c in decision.changes],
                     "cost_after": decision.cost_after, "note": note},
            actor=approver))

    def record_denial(self, decision, approver: str, note: str = "") -> AuditEvent:
        return self.append(AuditEvent(
            timestamp=utcnow().isoformat(), kind="denial",
            decision_id=decision.decision_id, action=decision.action.value,
            summary=f"recusa humana de {decision.action.value} por {approver}",
            payload={"changes": [c.to_dict() for c in decision.changes], "note": note},
            actor=approver))

    def record_manual(self, profile_slug: str, mode: str, actor: str, note: str = "") -> AuditEvent:
        return self.append(AuditEvent(
            timestamp=utcnow().isoformat(), kind="manual", decision_id="",
            action="config",
            summary=f"configuração manual: perfil={profile_slug} modo={mode}",
            payload={"profile": profile_slug, "mode": mode, "note": note}, actor=actor))

    # ------------------------------------------------------------------ leitura
    def events(self) -> List[AuditEvent]:
        return list(self._events)

    def filter(self, *, kind: Optional[str] = None, action: Optional[str] = None,
               layer: Optional[str] = None) -> List[AuditEvent]:
        out = []
        for ev in self._events:
            if kind and ev.kind != kind:
                continue
            if action and ev.action != action:
                continue
            if layer and not any(c.get("layer") == layer
                                 for c in ev.payload.get("changes", [])):
                continue
            out.append(ev)
        return out

    def to_jsonl(self) -> str:
        return "\n".join(ev.to_json() for ev in self._events)

    def stats(self) -> Dict[str, int]:
        out: Dict[str, int] = {}
        for ev in self._events:
            if ev.kind == "decision":
                out[ev.action] = out.get(ev.action, 0) + 1
        return out

    def metrics_histogram(self) -> Dict[str, int]:
        """Quantas vezes cada métrica foi o gatilho de alguma decisão."""
        out: Dict[str, int] = {}
        for ev in self._events:
            if ev.kind != "decision":
                continue
            for metric in ev.payload.get("metrics", []):
                out[metric] = out.get(metric, 0) + 1
        return out

    # ------------------------------------------------------------------ interno
    @staticmethod
    def _summarize(decision) -> str:
        layers = ", ".join(sorted({c.layer for c in decision.changes})) or "-"
        metrics = ", ".join(sorted({r.metric for r in decision.reasons})) or "sem gatilho"
        return (f"{decision.action.value} em [{layers}] | motivo: {metrics} | "
                f"custo {decision.cost_before:.2f}→{decision.cost_after:.2f} "
                f"(teto {decision.cost_cap:.2f} {decision.currency})")