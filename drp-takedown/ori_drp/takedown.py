"""Fluxo de takedown: máquina de estados, aprovação humana e SLA."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Any

from .catalog import ChannelCatalog
from .errors import DuplicateError, GovernanceError, NotFoundError, WorkflowError
from .evidence import EvidencePackageBuilder
from .governance import assert_approver_role, assert_segregation
from .models import (
    CaseStatus,
    Origin,
    Severity,
    new_id,
    parse_ts,
    utcnow,
)
from .store import Store

# Máquina de estados do caso de takedown.
TRANSITIONS: dict[CaseStatus, tuple[CaseStatus, ...]] = {
    CaseStatus.TRIAGE: (CaseStatus.AWAITING_APPROVAL, CaseStatus.DISMISSED, CaseStatus.CLOSED),
    CaseStatus.AWAITING_APPROVAL: (CaseStatus.APPROVED, CaseStatus.DISMISSED, CaseStatus.CLOSED),
    CaseStatus.APPROVED: (CaseStatus.PACKAGED, CaseStatus.CLOSED),
    CaseStatus.PACKAGED: (CaseStatus.SUBMITTED, CaseStatus.CLOSED),
    CaseStatus.SUBMITTED: (CaseStatus.IN_REVIEW, CaseStatus.REMOVED, CaseStatus.REFUSED, CaseStatus.CLOSED),
    CaseStatus.IN_REVIEW: (CaseStatus.REMOVED, CaseStatus.REFUSED, CaseStatus.CLOSED),
    CaseStatus.REMOVED: (CaseStatus.RECURRING, CaseStatus.CLOSED),
    CaseStatus.RECURRING: (CaseStatus.PACKAGED, CaseStatus.SUBMITTED, CaseStatus.CLOSED),
    CaseStatus.REFUSED: (CaseStatus.AWAITING_APPROVAL, CaseStatus.CLOSED),
    CaseStatus.DISMISSED: (),
    CaseStatus.CLOSED: (),
}

PRIORITY_BY_SEVERITY: dict[str, str] = {
    Severity.CRITICAL.value: "P1",
    Severity.HIGH.value: "P2",
    Severity.MEDIUM.value: "P3",
    Severity.LOW.value: "P4",
    Severity.INFO.value: "P5",
}


class TakedownService:
    def __init__(self, store: Store, catalog: ChannelCatalog,
                 evidence: EvidencePackageBuilder) -> None:
        self.store = store
        self.catalog = catalog
        self.evidence = evidence

    # ---- leitura -------------------------------------------------------------
    def get_case(self, case_id: str) -> dict[str, Any]:
        return self.store.require("cases", case_id, "caso")

    def list_cases(self, tenant_id: str, *, status: CaseStatus | None = None) -> list[dict[str, Any]]:
        if status:
            return self.store.query(
                "SELECT * FROM cases WHERE tenant_id = ? AND status = ? ORDER BY created_at DESC",
                (tenant_id, status.value),
            )
        return self.store.query(
            "SELECT * FROM cases WHERE tenant_id = ? ORDER BY created_at DESC", (tenant_id,)
        )

    def timeline(self, case_id: str) -> list[dict[str, Any]]:
        """Eventos do caso em ordem real de registro (rowid = ordem de inserção).

        Não se ordena por `created_at`: os timestamps têm precisão de segundo,
        então várias transições do mesmo fluxo caem no mesmo segundo e o
        desempate por `id` (aleatório) embaralharia a sequência.
        """
        self.get_case(case_id)
        return self.store.query(
            "SELECT * FROM case_events WHERE case_id = ? ORDER BY rowid", (case_id,)
        )

    def approvals(self, case_id: str) -> list[dict[str, Any]]:
        return self.store.query(
            "SELECT * FROM approvals WHERE case_id = ? ORDER BY rowid", (case_id,)
        )

    # ---- abertura -------------------------------------------------------------
    def open_case(
        self,
        tenant_id: str,
        finding_id: str,
        actor: str,
        *,
        channel_id: str | None = None,
        origin: Origin = Origin.MONITORING,
        hunting_ref: dict[str, Any] | None = None,
        recurrence_of: str | None = None,
    ) -> dict[str, Any]:
        finding = self.store.require("findings", finding_id, "achado")
        if finding["tenant_id"] != tenant_id:
            raise NotFoundError(f"achado não pertence ao tenant: {finding_id}")
        existing = self.store.one(
            "SELECT id, status FROM cases WHERE finding_id = ? AND status NOT IN ('encerrado','descartado')",
            (finding_id,),
        )
        if existing:
            raise DuplicateError(
                f"Já existe caso ativo para este achado: {existing['id']} ({existing['status']})"
            )
        if channel_id:
            channel = self.catalog.get(channel_id)
            if not channel["official"]:
                raise GovernanceError("Canal selecionado não está marcado como oficial.")

        case_id = new_id("caso")
        ts = utcnow()
        row = {
            "id": case_id,
            "tenant_id": tenant_id,
            "finding_id": finding_id,
            "channel_id": channel_id,
            "status": CaseStatus.TRIAGE.value,
            "priority": PRIORITY_BY_SEVERITY.get(finding["severity"], "P3"),
            "origin": origin.value,
            "hunting_ref": hunting_ref,
            "recurrence_of": recurrence_of,
            "requested_by": actor,
            "created_at": ts,
            "updated_at": ts,
            "notes": None,
        }
        self.store.insert("cases", row)
        # A abertura NÃO gera evento de transição (o estado inicial vive no caso
        # e na auditoria); apenas mudanças de estado entram no timeline.
        self.store.audit(actor=actor, action="caso.aberto", entity="case", entity_id=case_id,
                         tenant_id=tenant_id,
                         payload={"achado": finding_id, "origem": origin.value,
                                  "reincidencia_de": recurrence_of})
        self.store.commit()
        return self.get_case(case_id)

    # ---- transições -----------------------------------------------------------
    def _event(self, case_id: str, tenant_id: str, from_status: CaseStatus | None,
               to_status: CaseStatus, actor: str, reason: str | None) -> None:
        self.store.insert(
            "case_events",
            {
                "id": new_id("evt"),
                "tenant_id": tenant_id,
                "case_id": case_id,
                "from_status": from_status.value if from_status else None,
                "to_status": to_status.value,
                "actor": actor,
                "reason": reason,
                "created_at": utcnow(),
            },
        )

    def _transition(self, case_id: str, to_status: CaseStatus, actor: str,
                    reason: str | None = None, extra: dict[str, Any] | None = None) -> dict[str, Any]:
        case = self.get_case(case_id)
        current = CaseStatus(case["status"])
        if to_status not in TRANSITIONS[current]:
            raise WorkflowError(
                f"Transição inválida: {current.value} → {to_status.value}. "
                f"Permitidas: {', '.join(s.value for s in TRANSITIONS[current]) or 'nenhuma'}."
            )
        fields: dict[str, Any] = {"status": to_status.value, "updated_at": utcnow()}
        if extra:
            fields.update(extra)
        if to_status in (CaseStatus.CLOSED, CaseStatus.DISMISSED):
            fields["closed_at"] = utcnow()
        self.store.update("cases", "id", case_id, fields)
        self._event(case_id, case["tenant_id"], current, to_status, actor, reason)
        self.store.audit(actor=actor, action=f"caso.{to_status.value}", entity="case",
                         entity_id=case_id, tenant_id=case["tenant_id"],
                         payload={"de": current.value, "para": to_status.value, "motivo": reason})
        self.store.commit()
        return self.get_case(case_id)

    # ---- etapas de negócio ----------------------------------------------------
    def triage(self, case_id: str, actor: str, *, reason: str | None = None,
               dismiss: bool = False) -> dict[str, Any]:
        """Fim da triagem: encaminha para aprovação humana ou descarta."""
        if dismiss:
            return self._transition(case_id, CaseStatus.DISMISSED, actor, reason or "Falso positivo")
        return self._transition(case_id, CaseStatus.AWAITING_APPROVAL, actor,
                                reason or "Triagem concluída; encaminhado para aprovação")

    def assign_channel(self, case_id: str, channel_id: str, actor: str) -> dict[str, Any]:
        case = self.get_case(case_id)
        if CaseStatus(case["status"]) in (CaseStatus.DISMISSED, CaseStatus.CLOSED):
            raise WorkflowError("Caso encerrado/descartado não aceita troca de canal.")
        channel = self.catalog.get(channel_id)
        if not channel["official"]:
            raise GovernanceError("Canal selecionado não está marcado como oficial.")
        self.store.update("cases", "id", case_id, {"channel_id": channel_id, "updated_at": utcnow()})
        self.store.audit(actor=actor, action="caso.canal_definido", entity="case", entity_id=case_id,
                         tenant_id=case["tenant_id"],
                         payload={"canal": channel_id, "plataforma": channel["platform_name"]})
        self.store.commit()
        return self.get_case(case_id)

    def approve(self, case_id: str, approver: str, role: str, justification: str) -> dict[str, Any]:
        """Aprovação humana obrigatória (com segregação de função)."""
        assert_approver_role(role)
        case = self.get_case(case_id)
        if CaseStatus(case["status"]) is not CaseStatus.AWAITING_APPROVAL:
            raise WorkflowError(
                f"Aprovação só é possível em 'aguardando_aprovacao'. Estado atual: {case['status']}."
            )
        assert_segregation(case["requested_by"], approver)
        if not justification or not justification.strip():
            raise GovernanceError("Justificativa da aprovação é obrigatória.")
        approved_at = utcnow()
        self.store.insert(
            "approvals",
            {
                "id": new_id("apr"),
                "tenant_id": case["tenant_id"],
                "case_id": case_id,
                "approver": approver,
                "approver_role": role,
                "decision": "aprovado",
                "justification": justification.strip(),
                "created_at": approved_at,
            },
        )
        return self._transition(
            case_id, CaseStatus.APPROVED, approver, justification,
            extra={"approved_by": approver, "approved_at": approved_at},
        )

    def reject(self, case_id: str, approver: str, role: str, justification: str) -> dict[str, Any]:
        assert_approver_role(role)
        case = self.get_case(case_id)
        if CaseStatus(case["status"]) is not CaseStatus.AWAITING_APPROVAL:
            raise WorkflowError("Recusa só é possível em 'aguardando_aprovacao'.")
        self.store.insert(
            "approvals",
            {
                "id": new_id("apr"),
                "tenant_id": case["tenant_id"],
                "case_id": case_id,
                "approver": approver,
                "approver_role": role,
                "decision": "recusado",
                "justification": justification,
                "created_at": utcnow(),
            },
        )
        return self._transition(case_id, CaseStatus.DISMISSED, approver,
                                justification or "Aprovação recusada")

    def build_package(self, case_id: str, actor: str, *,
                      include_personal_data: bool = False,
                      out_dir: str = "ori_drp_pacotes") -> dict[str, Any]:
        case = self.get_case(case_id)
        if not case["channel_id"]:
            raise GovernanceError("Defina o canal oficial antes de gerar o pacote.")
        result = self.evidence.build_package(
            case_id, actor, include_personal_data=include_personal_data, out_dir=out_dir
        )
        self._transition(case_id, CaseStatus.PACKAGED, actor,
                         f"Pacote gerado ({result['hash_pacote'][:12]}…)")
        return result

    def submit(self, case_id: str, actor: str) -> dict[str, Any]:
        """Registra o envio pelo canal oficial.

        Ordem das validações:
          1) aprovação humana (governança);
          2) estado atual (transição válida: só a partir de 'pacote_gerado');
          3) pacote de evidências;
          4) canal oficial de destino.
        """
        case = self.get_case(case_id)
        if not case["approved_by"]:
            raise GovernanceError("Nenhuma solicitação sai sem aprovação humana registrada.")
        current = CaseStatus(case["status"])
        if current is not CaseStatus.PACKAGED:
            raise WorkflowError(
                f"Envio só é possível a partir de 'pacote_gerado'. Estado atual: {current.value}."
            )
        if not case["package_hash"]:
            raise GovernanceError("Gere o pacote de evidências antes do envio.")
        if not case["channel_id"]:
            raise GovernanceError("Selecione o canal oficial antes do envio.")
        channel = self.catalog.get(case["channel_id"])
        if not channel["official"]:
            raise GovernanceError("O canal de destino não é oficial.")
        now = datetime.now(timezone.utc).replace(microsecond=0)
        first_due = now + timedelta(hours=int(channel["sla_first_response_hours"]))
        resolution_due = now + timedelta(hours=int(channel["sla_resolution_hours"]))
        return self._transition(
            case_id, CaseStatus.SUBMITTED, actor,
            f"Enviado pelo canal oficial: {channel['platform_name']}",
            extra={
                "submitted_at": now.isoformat(),
                "first_response_due": first_due.isoformat(),
                "resolution_due": resolution_due.isoformat(),
            },
        )

    def mark_in_review(self, case_id: str, actor: str, *, note: str | None = None) -> dict[str, Any]:
        return self._transition(case_id, CaseStatus.IN_REVIEW, actor, note or "Em análise pelo destinatário")

    def mark_removed(self, case_id: str, actor: str, *, note: str | None = None) -> dict[str, Any]:
        return self._transition(case_id, CaseStatus.REMOVED, actor, note or "Remoção confirmada")

    def mark_refused(self, case_id: str, actor: str, *, reason: str | None = None) -> dict[str, Any]:
        return self._transition(case_id, CaseStatus.REFUSED, actor, reason or "Solicitação recusada")

    def mark_recurrence(self, case_id: str, actor: str, *, reason: str | None = None) -> dict[str, Any]:
        return self._transition(case_id, CaseStatus.RECURRING, actor,
                                reason or "Reincidência detectada após remoção")

    def retry_after_refusal(self, case_id: str, actor: str, *, channel_id: str | None = None,
                            reason: str | None = None) -> dict[str, Any]:
        """Após recusa, reabre para nova aprovação (outro canal oficial)."""
        case = self._transition(case_id, CaseStatus.AWAITING_APPROVAL, actor,
                                reason or "Nova tentativa por outro canal oficial")
        if channel_id:
            case = self.assign_channel(case_id, channel_id, actor)
        return case

    def close(self, case_id: str, actor: str, *, reason: str | None = None) -> dict[str, Any]:
        return self._transition(case_id, CaseStatus.CLOSED, actor, reason or "Caso encerrado")

    # ---- SLA ------------------------------------------------------------------
    def sla_alerts(self, tenant_id: str | None = None,
                   now: datetime | None = None) -> list[dict[str, Any]]:
        """Lista casos pendentes com alerta de prazo vencido ou próximo do vencimento."""
        now = now or datetime.now(timezone.utc)
        sql = "SELECT * FROM cases WHERE status IN ('solicitado','em_analise')"
        params: tuple[Any, ...] = ()
        if tenant_id:
            sql += " AND tenant_id = ?"
            params = (tenant_id,)
        alerts: list[dict[str, Any]] = []
        for case in self.store.query(sql, params):
            for field, label in (("first_response_due", "primeira_resposta"),
                                 ("resolution_due", "resolucao")):
                due_raw = case.get(field)
                if not due_raw:
                    continue
                due = parse_ts(due_raw).astimezone(timezone.utc)
                delta = (due - now).total_seconds() / 3600.0
                if delta < 0:
                    estado = "vencido"
                elif delta <= 24:
                    estado = "proximo_vencimento"
                else:
                    continue
                alerts.append(
                    {
                        "caso_id": case["id"],
                        "status": case["status"],
                        "prazo": label,
                        "vencimento": due_raw,
                        "estado": estado,
                        "horas_restantes": round(delta, 1),
                        "canal_id": case["channel_id"],
                    }
                )
        alerts.sort(key=lambda a: a["horas_restantes"])
        return alerts