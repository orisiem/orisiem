"""Plano de atualizacao ordenado, janela estimada, risco e impacto."""

from __future__ import annotations

from dataclasses import dataclass, field

from .models import PlanItem, SEVERITY_ORDER
from .versioning import compute_bump

PHASE_ORDER = {
    "downgrade": 0,
    "seguranca": 1,
    "vulnerabilidade": 2,
    "bug": 3,
    "melhoria": 4,
}


@dataclass
class Plan:
    items: list[PlanItem] = field(default_factory=list)
    risk: str = "baixo"
    estimated_minutes: float = 0.0
    bump: str | None = None
    baseline_critical_ids: list[str] = field(default_factory=list)
    direction: str = "upgrade"
    target_version: str = ""
    impact: dict | None = None

    @property
    def manual_items(self) -> list[PlanItem]:
        return [i for i in self.items if not i.executable]

    def to_dict(self) -> dict:
        return {
            "risk": self.risk,
            "estimated_minutes": round(self.estimated_minutes, 2),
            "bump": self.bump,
            "direction": self.direction,
            "target_version": self.target_version,
            "items": [i.to_dict() for i in self.items],
            "impact": self.impact,
        }


def phase_for(finding) -> str:
    kind = finding.kind
    if kind == "seguranca":
        return "seguranca"
    if kind == "vulnerabilidade":
        return "vulnerabilidade" if finding.severity in ("critical", "high") else "melhoria"
    if kind in ("bug", "falha", "sobrecarga"):
        return "bug"
    return "melhoria"


def _estimate_minutes(finding) -> float:
    payload = finding.payload or {}
    if finding.kind == "seguranca":
        packages = payload.get("packages") or []
        if any(str(p.get("name", "")).startswith("linux-") for p in packages):
            return 3.0
        return 0.5 * max(1, len(packages))
    if finding.kind == "desatualizado":
        return 2.0
    if finding.kind == "vulnerabilidade":
        return 1.0
    if finding.kind == "bug":
        return 1.0
    if finding.kind == "sobrecarga":
        return 1.5
    if finding.kind == "falha":
        return 2.0
    return 1.0


def _is_reversible(finding) -> bool:
    if finding.kind == "falha" and finding.component == "host":
        return False
    return True


def _risk(items: list[PlanItem]) -> str:
    if any(i.severity == "critical" for i in items) or any(
        not i.reversible for i in items
    ):
        return "alto"
    if any(i.severity == "high" for i in items):
        return "medio"
    return "baixo"


def build_plan(
    findings,
    baseline_critical_ids=None,
    impact: dict | None = None,
    direction: str = "upgrade",
    target_version: str = "",
) -> Plan:
    items: list[PlanItem] = []
    for finding in findings:
        payload = dict(finding.payload or {})
        manual = bool(payload.get("manual"))
        items.append(
            PlanItem(
                phase=phase_for(finding),
                kind=finding.kind,
                component=finding.component,
                severity=finding.severity,
                description=finding.description,
                action=finding.recommended_action,
                est_minutes=_estimate_minutes(finding),
                reversible=_is_reversible(finding),
                executable=bool(finding.fix_available) and not manual,
                source_id=finding.id,
                payload=payload,
            )
        )

    items.sort(
        key=lambda i: (
            PHASE_ORDER.get(i.phase, 9),
            SEVERITY_ORDER.get(i.severity, 9),
            i.component,
            i.description,
        )
    )

    return Plan(
        items=items,
        risk=_risk(items),
        estimated_minutes=sum(i.est_minutes for i in items),
        bump=compute_bump(items),
        baseline_critical_ids=list(baseline_critical_ids or []),
        direction=direction,
        target_version=target_version,
        impact=impact,
    )