"""Pipeline SOC ponta a ponta: ingestão -> detecção/CTI -> caso -> SOAR.

Cola operacional que faltava entre os módulos: cada alerta vira caso
(com SLA), cada execução SOAR entra na linha do tempo do caso e passo
aguardando aprovação pode ser aprovado depois **sem reexecutar** os
passos já concluídos (ticket não duplica) e sem reprocessar o evento
(correlação não dispara de novo). Também converte avaliação de
vulnerabilidade KEV/EPSS em alerta/caso priorizado.
"""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Iterable

from .cases import Case, CaseError, CaseManager
from .engine import Engine
from .ingest import parse_any
from .models import Alert, Event
from .playbooks import DESTRUCTIVE_ACTIONS, Approval, Playbook
from .tenancy import normalize_tenant_id


class SocPipeline:
    """Engine + CaseManager com retomada de aprovação SOAR por caso."""

    def __init__(self, engine: Engine, cases: CaseManager | None = None):
        """Liga um Engine (por tenant) à fila de casos."""
        self.engine = engine
        self.cases = cases or CaseManager(
            require_tenant=bool(engine.tenant_id))
        if engine.tenant_id:
            # Manager compartilhado também fica fail-closed por tenant.
            self.cases.require_tenant = True
        # case_id -> (playbook, alerta, passos já concluídos)
        self._pending: dict[str, tuple[Playbook, Alert, set[str]]] = {}

    # ---------------------------------------------------------- ingestão
    def ingest(self, raw: Any, *, source: str = "soc",
               approved_steps: Iterable[str] = ()) -> dict[str, Any]:
        """Registro bruto (dict/texto) -> normaliza, detecta, abre casos.

        Registro em quarentena devolve o motivo e não abre caso.
        """
        result = parse_any(raw, source=source)
        if result.event is None:
            quarantine = result.quarantine
            return {"quarantined": True,
                    "reason": getattr(quarantine, "reason", "inválido"),
                    "alerts": [], "cases": [], "executions": []}
        return self.process(result.event, approved_steps=approved_steps)

    def process(self, event: Event, *,
                approved_steps: Iterable[str] = ()) -> dict[str, Any]:
        """Evento normalizado -> alertas, casos (dedupe) e execuções SOAR."""
        outcome = self.engine.process(event, approved_steps=approved_steps)
        opened: list[dict[str, Any]] = []
        executions_by_alert: dict[str, list[dict[str, Any]]] = {}
        for execution in outcome["executions"]:
            executions_by_alert.setdefault(execution["alert_id"],
                                           []).append(execution)
        for alert_data in outcome["alerts"]:
            case, created = self.cases.open_case(alert_data)
            for execution in executions_by_alert.get(alert_data["id"], []):
                self.cases.record_execution(
                    case.id, execution,
                    at=datetime.fromisoformat(alert_data["created_at"]),
                    tenant_id=self.engine.tenant_id or None)
                if execution["status"] == "paused_approval":
                    self._remember_pending(case, alert_data, execution)
            opened.append({"case_id": case.id, "created": created,
                           "alert_id": alert_data["id"],
                           "rule_id": alert_data["rule_id"],
                           "severity": alert_data["severity"],
                           "status": case.status})
        outcome["cases"] = opened
        outcome["quarantined"] = False
        return outcome

    def process_many(self, raws: Iterable[Any], **kwargs: Any
                     ) -> list[dict[str, Any]]:
        """Processa registros brutos em sequência (ordem preservada)."""
        return [self.ingest(raw, **kwargs) for raw in raws]

    # ---------------------------------------------------------- aprovação
    def _remember_pending(self, case: Case, alert_data: dict[str, Any],
                          execution: dict[str, Any]) -> None:
        playbook = next((p for p in self.engine.playbooks
                         if p.id == execution["playbook_id"]), None)
        if playbook is None:
            return
        done = {str(s["id"]) for s in execution.get("steps") or []
                if s.get("status") == "ok"}
        alert = Alert(
            rule_id=alert_data["rule_id"], title=alert_data["title"],
            severity=alert_data["severity"],
            event_ids=list(alert_data.get("event_ids") or []),
            group_key=dict(alert_data.get("group_key") or {}),
            tags=list(alert_data.get("tags") or []),
            description=alert_data.get("description") or "",
            context=dict(alert_data.get("context") or {}),
            created_at=datetime.fromisoformat(alert_data["created_at"]),
            id=alert_data["id"], kind=alert_data.get("kind") or "detection",
            tenant_id=alert_data.get("tenant_id") or "",
            environment=alert_data.get("environment") or "")
        self._pending[case.id] = (playbook, alert, done)

    def pending_approvals(self) -> list[dict[str, Any]]:
        """Passos destrutivos aguardando decisão humana, por caso."""
        pending = []
        for case_id, (playbook, alert, done) in self._pending.items():
            for step in playbook.steps:
                step_id = str(step.get("id") or step["action"])
                if (step.get("requires_approval")
                        or step["action"] in DESTRUCTIVE_ACTIONS) \
                        and step_id not in done:
                    pending.append({"case_id": case_id,
                                    "playbook_id": playbook.id,
                                    "step_id": step_id,
                                    "action": step["action"],
                                    "alert_id": alert.id,
                                    "severity": alert.severity})
        return pending

    def approve(self, case_id: str, step_id: str, *, approver: str,
                at: datetime | None = None) -> dict[str, Any]:
        """Aprova e executa só o passo pendente (sem duplicar os feitos).

        Aprovador é obrigatório e fica na linha do tempo; ao concluir,
        o caso avança para ``contained`` se ainda estiver aberto.
        """
        if not approver.strip():
            raise CaseError("aprovação exige aprovador nominal")
        entry = self._pending.get(case_id)
        if entry is None:
            raise CaseError(f"sem aprovação pendente para o caso {case_id}")
        playbook, alert, done = entry
        if self.engine.tenant_id and alert.tenant_id != self.engine.tenant_id:
            raise CaseError("aprovação de caso de outro tenant recusada")
        # Só aprova passo realmente pendente deste caso: step_id livre
        # aprovaria passo futuro/destrutivo que ninguém revisou.
        pending = {str(step.get("id") or step["action"])
                   for step in playbook.steps
                   if (step.get("requires_approval")
                       or step["action"] in DESTRUCTIVE_ACTIONS)
                   and str(step.get("id") or step["action"]) not in done}
        if step_id not in pending:
            raise CaseError(
                f"passo {step_id} não está aguardando aprovação neste caso")
        moment = at or datetime.now(timezone.utc)
        tenant = self.engine.tenant_id or None
        self.cases.add_note(case_id, f"aprovado passo {step_id}",
                            actor=approver, at=moment, tenant_id=tenant)
        # Aprovação vinculada a playbook+passo+alerta e de uso único:
        # não vaza p/ outro caso com o mesmo step_id.
        execution = self.engine.executor.run(
            playbook, alert, skip_steps=done,
            approvals=[Approval(playbook.id, step_id, alert.id,
                                approver=approver.strip())],
            approved_by=approver.strip())
        data = execution.to_dict()
        self.cases.record_execution(case_id, data, actor=approver, at=moment,
                                    tenant_id=tenant)
        done |= {str(s["id"]) for s in data["steps"]
                 if s.get("status") == "ok"}
        if data["status"] == "paused_approval":
            self._pending[case_id] = (playbook, alert, done)
        else:
            self._pending.pop(case_id, None)
            case = self.cases.get(case_id, tenant_id=tenant)
            if data["status"] in ("completed", "partial") and \
                    case.status in ("new", "triaged", "in_progress"):
                self.cases.transition(case_id, "contained",
                                      actor=approver, at=moment,
                                      note="contenção SOAR aprovada",
                                      tenant_id=tenant)
        return data

    def reject(self, case_id: str, step_id: str, *, approver: str,
               at: datetime | None = None, reason: str = "") -> Case:
        """Recusa o passo pendente; nada executa e a decisão é auditada."""
        if not approver.strip():
            raise CaseError("recusa exige aprovador nominal")
        entry = self._pending.get(case_id)
        if entry is None:
            raise CaseError(f"sem aprovação pendente para o caso {case_id}")
        playbook, _alert, done = entry
        pending = {str(step.get("id") or step["action"])
                   for step in playbook.steps
                   if (step.get("requires_approval")
                       or step["action"] in DESTRUCTIVE_ACTIONS)
                   and str(step.get("id") or step["action"]) not in done}
        if step_id not in pending:
            raise CaseError(
                f"passo {step_id} não está aguardando aprovação neste caso")
        self._pending.pop(case_id, None)
        return self.cases.add_note(
            case_id, f"recusado passo {step_id}: {reason}".rstrip(": "),
            actor=approver, at=at,
            tenant_id=self.engine.tenant_id or None)


def alert_from_vuln(record: Any, assessment: Any, *,
                    tenant_id: str = "", environment: str = "prod",
                    asset: str = "", at: datetime | None = None) -> Alert:
    """Converte registro+score de vulnerabilidade (KEV/EPSS/CVSS) em alerta.

    Severidade vem da banda do score; KEV nunca fica abaixo de high.
    """
    band = str(getattr(assessment, "band", "medium")).lower()
    severity = band if band in ("critical", "high", "medium", "low",
                                "informational") else "medium"
    if getattr(record, "kev", False) and severity in ("medium", "low",
                                                       "informational"):
        severity = "high"
    reasons = "; ".join(getattr(assessment, "reasons", []) or [])
    return Alert(
        rule_id="VULN-KEV-001" if getattr(record, "kev", False)
        else "VULN-001",
        title=f"Vulnerabilidade priorizada {record.canonical_id}"
              + (f" em {asset}" if asset else ""),
        severity=severity, event_ids=[],
        group_key={"vulnerability.id": record.canonical_id,
                   "host.name": asset},
        tags=["vulnerability", *(["kev"] if getattr(record, "kev", False)
                                 else [])],
        description=reasons,
        context={"host.name": asset or None,
                 "vulnerability.id": record.canonical_id,
                 "vulnerability.score": getattr(assessment, "score", None),
                 "vulnerability.priority": getattr(assessment, "priority",
                                                   None),
                 "vulnerability.sla_days": getattr(assessment, "sla_days",
                                                   None),
                 "vulnerability.kev": bool(getattr(record, "kev", False)),
                 "vulnerability.epss": getattr(record, "epss_score", None),
                 "vulnerability.cvss": getattr(record, "cvss_score", None)},
        created_at=at or datetime.now(timezone.utc), kind="vulnerability",
        tenant_id=normalize_tenant_id(tenant_id) if tenant_id else "",
        environment=(normalize_tenant_id(environment)
                     if tenant_id else ""))
