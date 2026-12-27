"""Casos SOC, SLA e MTTA/MTTR (original, dados sintéticos no MVP).

Um alerta vira caso com relógio próprio: ``created_at`` vem do alerta
(nunca da hora de leitura), prazos de reconhecimento (ack) e resolução
derivam da severidade, e toda transição entra na linha do tempo com
ator e instante injetáveis — testes determinísticos, sem relógio oculto.
Casos são isolados por tenant/ambiente: listar/ler com outro tenant
não enxerga o caso.
"""
from __future__ import annotations

import statistics
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any, Iterable

from .models import Alert, severity_rank

# severidade -> (ack em minutos, resolução em minutos)
DEFAULT_SLA: dict[str, tuple[int, int]] = {
    "critical": (15, 4 * 60),
    "high": (30, 8 * 60),
    "medium": (120, 24 * 60),
    "low": (8 * 60, 72 * 60),
    "informational": (24 * 60, 7 * 24 * 60),
}

STATUSES = ("new", "triaged", "in_progress", "contained",
            "resolved", "closed", "false_positive")
# transições válidas; resolved/closed/false_positive são terminais p/ SLA
_TRANSITIONS: dict[str, set[str]] = {
    "new": {"triaged", "in_progress", "contained", "resolved",
            "false_positive"},
    "triaged": {"in_progress", "contained", "resolved", "false_positive"},
    "in_progress": {"contained", "resolved", "false_positive", "triaged"},
    "contained": {"in_progress", "resolved", "false_positive"},
    "resolved": {"closed", "in_progress"},   # reabrir é permitido e auditado
    "closed": {"in_progress"},
    "false_positive": {"in_progress"},
}
TERMINAL = {"resolved", "closed", "false_positive"}


class CaseError(ValueError):
    """Transição inválida, caso inexistente ou violação de tenant."""


def _aware(value: datetime | None) -> datetime:
    """Datetime com fuso (naive assume UTC); None vira agora UTC."""
    if value is None:
        return datetime.now(timezone.utc)
    return value if value.tzinfo else value.replace(tzinfo=timezone.utc)


@dataclass
class Case:
    """Caso SOC aberto a partir de um alerta, com SLA e linha do tempo."""
    alert_id: str
    rule_id: str
    title: str
    severity: str
    created_at: datetime
    tenant_id: str = ""
    environment: str = ""
    id: str = field(default_factory=lambda: "case-" + uuid.uuid4().hex[:12])
    status: str = "new"
    assignee: str = ""
    context: dict[str, Any] = field(default_factory=dict)
    event_ids: list[str] = field(default_factory=list)
    ack_at: datetime | None = None
    contained_at: datetime | None = None
    resolved_at: datetime | None = None
    closed_at: datetime | None = None
    sla_ack_minutes: int = 120
    sla_resolve_minutes: int = 24 * 60
    timeline: list[dict[str, Any]] = field(default_factory=list)

    @property
    def ack_deadline(self) -> datetime:
        """Prazo de reconhecimento (criação + SLA de ack)."""
        return self.created_at + timedelta(minutes=self.sla_ack_minutes)

    @property
    def resolve_deadline(self) -> datetime:
        """Prazo de resolução (criação + SLA de resolução)."""
        return self.created_at + timedelta(minutes=self.sla_resolve_minutes)

    def sla_state(self, now: datetime | None = None) -> dict[str, Any]:
        """Estado do SLA no instante dado: prazos, estouros e tempos."""
        moment = _aware(now)
        ack_ref = self.ack_at or moment
        res_ref = self.resolved_at or moment
        return {
            "ack_deadline": self.ack_deadline.isoformat(),
            "resolve_deadline": self.resolve_deadline.isoformat(),
            "ack_breached": ack_ref > self.ack_deadline,
            "resolve_breached": res_ref > self.resolve_deadline
            and self.status != "false_positive",
            "ack_minutes": (round((self.ack_at - self.created_at)
                                  .total_seconds() / 60, 2)
                            if self.ack_at else None),
            "resolve_minutes": (round((self.resolved_at - self.created_at)
                                      .total_seconds() / 60, 2)
                                if self.resolved_at else None),
            "age_minutes": round((moment - self.created_at)
                                 .total_seconds() / 60, 2),
        }

    def to_dict(self, now: datetime | None = None) -> dict[str, Any]:
        """Serializa o caso com SLA calculado no instante dado."""
        def iso(value: datetime | None) -> str | None:
            return value.isoformat() if value else None
        return {
            "id": self.id, "alert_id": self.alert_id,
            "rule_id": self.rule_id, "title": self.title,
            "severity": self.severity, "status": self.status,
            "assignee": self.assignee, "tenant_id": self.tenant_id,
            "environment": self.environment,
            "created_at": iso(self.created_at), "ack_at": iso(self.ack_at),
            "contained_at": iso(self.contained_at),
            "resolved_at": iso(self.resolved_at),
            "closed_at": iso(self.closed_at),
            "event_ids": list(self.event_ids), "context": dict(self.context),
            "sla": self.sla_state(now), "timeline": list(self.timeline),
        }


class CaseManager:
    """Fila de casos em memória, isolada por tenant, com métricas SOC."""

    def __init__(self, sla: dict[str, tuple[int, int]] | None = None,
                 *, require_tenant: bool = False):
        """Aceita política de SLA própria; padrão é DEFAULT_SLA.

        ``require_tenant=True`` (multi-tenant): ler/listar/métricas/
        operar sem ``tenant_id`` é negado — esquecer o filtro nunca
        vira leitura global de casos de todos os clientes.
        """
        self.require_tenant = require_tenant
        self.sla = dict(sla or DEFAULT_SLA)
        self._cases: dict[str, Case] = {}
        self._by_alert: dict[tuple[str, str], str] = {}  # (tenant, alert)->case

    # ---------------------------------------------------------- abertura
    def open_case(self, alert: Alert | dict[str, Any], *,
                  at: datetime | None = None) -> tuple[Case, bool]:
        """Abre caso do alerta (dedupe por tenant+alerta).

        Devolve (caso, criado_agora). Reprocessar o mesmo alerta não
        duplica caso nem reinicia o relógio de SLA.
        """
        data = alert.to_dict() if isinstance(alert, Alert) else dict(alert)
        tenant = str(data.get("tenant_id") or "")
        marked = str(data.get("ori.tenant_id") or "")
        if tenant and marked and tenant != marked:
            raise CaseError("alerta com tenant_id conflitante (cross-tenant)")
        tenant = tenant or marked
        if self.require_tenant and not tenant:
            raise CaseError("caso multi-tenant exige tenant_id no alerta")
        key = (tenant, str(data.get("id") or ""))
        if key[1] and key in self._by_alert:
            return self._cases[self._by_alert[key]], False
        severity = str(data.get("severity") or "medium").lower()
        ack_min, res_min = self.sla.get(severity, self.sla["medium"])
        created = at
        if created is None and data.get("created_at"):
            created = datetime.fromisoformat(
                str(data["created_at"]).replace("Z", "+00:00"))
        case = Case(
            alert_id=key[1], rule_id=str(data.get("rule_id") or ""),
            title=str(data.get("title") or "Alerta sem título"),
            severity=severity, created_at=_aware(created),
            tenant_id=tenant, environment=str(data.get("environment") or ""),
            context=dict(data.get("context") or {}),
            event_ids=list(data.get("event_ids") or []),
            sla_ack_minutes=ack_min, sla_resolve_minutes=res_min)
        case.timeline.append({"at": case.created_at.isoformat(),
                              "actor": "ori-siem", "action": "opened",
                              "detail": f"alerta {case.alert_id} "
                                        f"({case.rule_id})"})
        self._cases[case.id] = case
        if key[1]:
            self._by_alert[key] = case.id
        return case, True

    # ---------------------------------------------------------- acesso
    def _require_scope(self, tenant_id: str | None) -> None:
        """Nega operação sem tenant quando o manager é multi-tenant."""
        if self.require_tenant and not tenant_id:
            raise CaseError("operação multi-tenant exige tenant_id")

    def get(self, case_id: str, *, tenant_id: str | None = None) -> Case:
        """Lê caso; com tenant informado, outro tenant não enxerga."""
        self._require_scope(tenant_id)
        case = self._cases.get(case_id)
        if case is None or (tenant_id is not None
                            and case.tenant_id != tenant_id):
            raise CaseError(f"caso não encontrado: {case_id}")
        return case

    def list(self, *, tenant_id: str | None = None,
             status: str | None = None) -> list[Case]:
        """Fila priorizada: severidade desc., depois mais antigo primeiro."""
        self._require_scope(tenant_id)
        cases = [c for c in self._cases.values()
                 if (tenant_id is None or c.tenant_id == tenant_id)
                 and (status is None or c.status == status)]
        return sorted(cases, key=lambda c: (-severity_rank(c.severity),
                                            c.created_at))

    # ---------------------------------------------------------- operação
    def _log(self, case: Case, at: datetime, actor: str, action: str,
             detail: str = "") -> None:
        case.timeline.append({"at": at.isoformat(), "actor": actor,
                              "action": action, "detail": detail})

    def assign(self, case_id: str, assignee: str, *, actor: str = "soc",
               at: datetime | None = None,
               tenant_id: str | None = None) -> Case:
        """Atribui responsável; primeira atribuição conta como ack."""
        case = self.get(case_id, tenant_id=tenant_id)
        moment = _aware(at)
        case.assignee = assignee
        if case.ack_at is None:
            case.ack_at = moment
        self._log(case, moment, actor, "assigned", assignee)
        return case

    def transition(self, case_id: str, status: str, *, actor: str = "soc",
                   at: datetime | None = None, note: str = "",
                   tenant_id: str | None = None) -> Case:
        """Move o caso validando a máquina de estados e os marcos de SLA."""
        if status not in STATUSES:
            raise CaseError(f"status inválido: {status!r}")
        case = self.get(case_id, tenant_id=tenant_id)
        if status != case.status and status not in _TRANSITIONS[case.status]:
            raise CaseError(f"transição inválida: {case.status} -> {status}")
        moment = _aware(at)
        if moment < case.created_at:
            raise CaseError("instante anterior à criação do caso")
        previous, case.status = case.status, status
        if status != "new" and case.ack_at is None:
            case.ack_at = moment
        if status == "contained" and case.contained_at is None:
            case.contained_at = moment
        if status == "resolved":
            case.resolved_at = moment
        if status == "closed":
            case.closed_at = moment
            if case.resolved_at is None:
                case.resolved_at = moment
        if status == "in_progress" and previous in TERMINAL:
            case.resolved_at = case.closed_at = None  # reabertura zera marco
        self._log(case, moment, actor, f"status:{previous}->{status}", note)
        return case

    def add_note(self, case_id: str, note: str, *, actor: str = "soc",
                 at: datetime | None = None,
                 tenant_id: str | None = None) -> Case:
        """Registra nota do analista na linha do tempo."""
        case = self.get(case_id, tenant_id=tenant_id)
        self._log(case, _aware(at), actor, "note", note)
        return case

    def record_execution(self, case_id: str, execution: dict[str, Any], *,
                         actor: str = "soar", at: datetime | None = None,
                         tenant_id: str | None = None) -> Case:
        """Anexa execução SOAR (passos/aprovação) à linha do tempo."""
        case = self.get(case_id, tenant_id=tenant_id)
        steps = ", ".join(f"{s.get('id')}={s.get('status')}"
                          for s in execution.get("steps") or [])
        self._log(case, _aware(at), actor,
                  f"soar:{execution.get('playbook_id')}:"
                  f"{execution.get('status')}", steps)
        return case

    # ---------------------------------------------------------- métricas
    def metrics(self, *, tenant_id: str | None = None,
                now: datetime | None = None) -> dict[str, Any]:
        """MTTA/MTTR, cumprimento de SLA, estouros e fila por severidade."""
        moment = _aware(now)
        cases = self.list(tenant_id=tenant_id)
        acked = [(c.ack_at - c.created_at).total_seconds() / 60
                 for c in cases if c.ack_at]
        resolved = [(c.resolved_at - c.created_at).total_seconds() / 60
                    for c in cases
                    if c.resolved_at and c.status != "false_positive"]
        states = [c.sla_state(moment) for c in cases]
        measurable = [s for c, s in zip(cases, states)
                      if c.status != "false_positive"]
        breaches = [c.id for c, s in zip(cases, states)
                    if s["ack_breached"] or s["resolve_breached"]]
        open_cases = [c for c in cases if c.status not in TERMINAL]

        def agg(values: list[float]) -> dict[str, float | None]:
            if not values:
                return {"mean_minutes": None, "median_minutes": None,
                        "p90_minutes": None, "count": 0}
            ordered = sorted(values)
            p90 = ordered[min(len(ordered) - 1,
                              int(round(0.9 * (len(ordered) - 1))))]
            return {"mean_minutes": round(statistics.fmean(values), 2),
                    "median_minutes": round(statistics.median(values), 2),
                    "p90_minutes": round(p90, 2), "count": len(values)}

        by_severity: dict[str, int] = {}
        by_status: dict[str, int] = {}
        for case in cases:
            by_severity[case.severity] = by_severity.get(case.severity, 0) + 1
            by_status[case.status] = by_status.get(case.status, 0) + 1
        compliant = sum(1 for s in measurable
                        if not s["ack_breached"] and not s["resolve_breached"])
        return {
            "tenant_id": tenant_id, "generated_at": moment.isoformat(),
            "total": len(cases), "open": len(open_cases),
            "by_severity": by_severity, "by_status": by_status,
            "mtta": agg(acked), "mttr": agg(resolved),
            "sla_compliance_pct": (round(100 * compliant / len(measurable), 2)
                                   if measurable else None),
            "breached_case_ids": breaches,
            "oldest_open_minutes": (
                round(max((moment - c.created_at).total_seconds() / 60
                          for c in open_cases), 2) if open_cases else None),
        }
