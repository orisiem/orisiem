"""Aprovacao humana do plano de remediacao.

Regras:
- somente papel `approver` ou `admin` aprova/rejeita;
- separacao de funcoes: quem criou o plano nao aprova o proprio plano;
- a aprovacao grava o digest do plano; qualquer alteracao posterior no
  CONTEUDO do plano invalida a aprovacao (o executor recusa);
- aprovacao expira (TTL em horas, padrao 72);
- rejeicao exige motivo;
- tudo auditado com tenant_id.

O digest cobre apenas o conteudo imutavel do plano (passos sem os campos de
estado de execucao, achados e janela). Campos mutaveis pela execucao
(status, output, exit_code, started_at, finished_at, snapshot_id) ficam de
fora: uma simulacao (dry-run) nao pode invalidar a aprovacao.
"""
from __future__ import annotations

import dataclasses as dc
import datetime as dt

from . import audit as A
from . import rbac
from .audit import AuditLog
from .models import (Approval, PlanStatus, iso, new_id, parse_iso,
                     stable_digest, utcnow)
from .policy import PLAN_BLOCKED, PLAN_WAITING_WINDOW
from .rbac import AccessDenied

APPROVAL_TTL_HOURS = 72
MIN_REJECT_REASON = 10

#: Campos do passo que fazem parte do conteudo aprovado (imutaveis).
#: Fora daqui: status, output, exit_code, started_at, finished_at, snapshot_id.
IMMUTABLE_STEP_FIELDS = (
    "id", "host", "kind", "action", "order", "package", "from_version",
    "to_version", "requires_reboot", "snapshot_required", "finding_ids",
    "group", "depends_on", "impact", "rollback", "config_key",
    "config_value", "target_type",
)


class ApprovalError(Exception):
    pass


def steps_as_dicts(plan) -> list:
    data = plan if isinstance(plan, dict) else dc.asdict(plan)
    return [dc.asdict(s) if dc.is_dataclass(s) else dict(s)
            for s in (data.get("steps") or [])]


def _step_content(step: dict) -> dict:
    """Projecao imutavel do passo para o digest."""
    return {key: step[key] for key in IMMUTABLE_STEP_FIELDS if key in step}


def compute_plan_digest(plan) -> str:
    """Digest estavel do CONTEUDO executavel do plano (trava da aprovacao)."""
    data = plan if isinstance(plan, dict) else dc.asdict(plan)
    steps = [_step_content(s) for s in steps_as_dicts(data)]
    findings = sorted(str(x) for x in (data.get("finding_ids") or []))
    return stable_digest({
        "steps": steps,
        "findings": findings,
        "window": data.get("window"),
    })


class ApprovalService:
    def __init__(self, store, audit=None, clock=utcnow,
                 ttl_hours=APPROVAL_TTL_HOURS):
        self.store = store
        self.audit = audit or AuditLog(store)
        self.clock = clock
        self.ttl_hours = int(ttl_hours)

    # ------------------------------------------------------------ helpers
    def _role_value(self, role) -> str:
        return getattr(role, "value", str(role))

    def _require(self, role, permission, actor, tenant_id, subject):
        try:
            rbac.require(role, permission)
        except AccessDenied as exc:
            self.audit.record(action=A.A_ACCESS_DENIED, actor=actor,
                              role=self._role_value(role), tenant_id=tenant_id,
                              subject=subject, detail={"motivo": str(exc)})
            raise

    def _load(self, tenant_id, plan_id) -> dict:
        plan = self.store.get(tenant_id, "plan", plan_id)
        if plan is None:
            raise ApprovalError(f"plano {plan_id} nao encontrado")
        return plan

    # ------------------------------------------------------------- submit
    def submit(self, tenant_id, plan_id, actor, role="operator") -> dict:
        """Move o plano de rascunho/rejeitado para aguardando_aprovacao."""
        self._require(role, rbac.Permission.PLAN_CREATE, actor, tenant_id, plan_id)
        plan = self._load(tenant_id, plan_id)
        status = plan.get("status")
        if status == PlanStatus.PENDING.value:
            return plan
        if status not in (PlanStatus.DRAFT.value, PlanStatus.REJECTED.value):
            raise ApprovalError(f"plano em estado {status} nao pode ser submetido")
        plan["approvals"] = []
        plan["digest"] = compute_plan_digest(plan)
        plan["status"] = PlanStatus.PENDING.value
        self.store.put(tenant_id, "plan", plan, plan_id)
        self.audit.record(action=A.A_PLAN_SUBMITTED, actor=actor,
                          role=self._role_value(role), tenant_id=tenant_id,
                          subject=plan_id, detail={"digest": plan["digest"]})
        return plan

    # ------------------------------------------------------------ approve
    def approve(self, tenant_id, plan_id, actor, role="approver", comment="",
                now=None) -> dict:
        now = now or self.clock()
        self._require(role, rbac.Permission.PLAN_APPROVE, actor, tenant_id, plan_id)
        plan = self._load(tenant_id, plan_id)
        status = plan.get("status")
        if status == PlanStatus.APPROVED.value:
            raise ApprovalError("plano ja aprovado")
        if status == PLAN_BLOCKED:
            raise ApprovalError("plano bloqueado nao pode ser aprovado")
        if status not in (PlanStatus.PENDING.value, PLAN_WAITING_WINDOW):
            raise ApprovalError(f"plano em estado {status} nao pode ser aprovado")
        if not rbac.check_separation(plan.get("created_by", ""), actor):
            self.audit.record(
                action=A.A_ACCESS_DENIED, actor=actor, role=self._role_value(role),
                tenant_id=tenant_id, subject=plan_id,
                detail={"motivo": "separacao de funcoes: criador nao aprova o proprio plano"})
            raise ApprovalError("separacao de funcoes: criador do plano nao aprova")
        computed = compute_plan_digest(plan)
        if plan.get("digest") and plan["digest"] != computed:
            raise ApprovalError(
                "plano alterado apos criacao (digest divergente); submeta novamente")
        plan["digest"] = computed

        approval = Approval(id=new_id("apr"), plan_id=plan_id, tenant_id=tenant_id,
                            actor=actor, role=self._role_value(role),
                            decision="aprovado", comment=comment or "",
                            plan_digest=computed, at=iso(now))
        record = dc.asdict(approval)
        record["expires_at"] = iso(now + dt.timedelta(hours=self.ttl_hours))
        plan.setdefault("approvals", []).append(record)
        plan["status"] = PlanStatus.APPROVED.value
        self.store.put(tenant_id, "plan", plan, plan_id)
        self.store.put(tenant_id, "approval", record, record["id"])
        self.audit.record(action=A.A_PLAN_APPROVED, actor=actor,
                          role=self._role_value(role), tenant_id=tenant_id,
                          subject=plan_id,
                          detail={"approval_id": record["id"], "digest": computed,
                                  "expira_em": record["expires_at"]})
        return record

    # ------------------------------------------------------------- reject
    def reject(self, tenant_id, plan_id, actor, role="approver", reason="",
               now=None) -> dict:
        now = now or self.clock()
        self._require(role, rbac.Permission.PLAN_APPROVE, actor, tenant_id, plan_id)
        plan = self._load(tenant_id, plan_id)
        if not isinstance(reason, str) or len(reason.strip()) < MIN_REJECT_REASON:
            raise ApprovalError(
                f"rejeicao exige motivo com pelo menos {MIN_REJECT_REASON} caracteres")
        status = plan.get("status")
        if status not in (PlanStatus.PENDING.value, PLAN_WAITING_WINDOW):
            raise ApprovalError(f"plano em estado {status} nao pode ser rejeitado")
        if not rbac.check_separation(plan.get("created_by", ""), actor):
            self.audit.record(
                action=A.A_ACCESS_DENIED, actor=actor, role=self._role_value(role),
                tenant_id=tenant_id, subject=plan_id,
                detail={"motivo": "separacao de funcoes: criador nao rejeita o proprio plano"})
            raise ApprovalError("separacao de funcoes: criador do plano nao rejeita")

        approval = Approval(id=new_id("apr"), plan_id=plan_id, tenant_id=tenant_id,
                            actor=actor, role=self._role_value(role),
                            decision="rejeitado", comment=reason.strip(),
                            plan_digest=plan.get("digest", ""), at=iso(now))
        record = dc.asdict(approval)
        record["expires_at"] = ""
        plan.setdefault("approvals", []).append(record)
        plan["status"] = PlanStatus.REJECTED.value
        self.store.put(tenant_id, "plan", plan, plan_id)
        self.store.put(tenant_id, "approval", record, record["id"])
        self.audit.record(action=A.A_PLAN_REJECTED, actor=actor,
                          role=self._role_value(role), tenant_id=tenant_id,
                          subject=plan_id, detail={"motivo": reason.strip()})
        return record

    # ------------------------------------------------------ consulta/estado
    def is_expired(self, approval, now=None) -> bool:
        now = now or self.clock()
        expires = (approval or {}).get("expires_at")
        if not expires:
            return False
        return parse_iso(expires) < now

    def approval_state(self, plan, now=None) -> tuple:
        """Retorna (aprovacao_valida | None, motivo).

        O digest e RECALCULADO a partir do conteudo atual do plano e comparado
        com o digest gravado na aprovacao: qualquer alteracao posterior no
        conteudo (passos, achados, janela) invalida a aprovacao. Alteracoes
        apenas de estado de execucao (dry-run) nao alteram o digest.
        """
        now = now or self.clock()
        data = plan if isinstance(plan, dict) else dc.asdict(plan)
        approvals = data.get("approvals") or []
        if not approvals:
            return None, "plano sem aprovacao registrada"
        last = approvals[-1]
        if last.get("decision") != "aprovado":
            return None, "ultima decisao foi rejeicao"
        try:
            computed = compute_plan_digest(data)
        except Exception:
            return None, "plano invalido para verificacao de digest"
        if last.get("plan_digest") != computed:
            return None, "digest do plano diverge da aprovacao (plano alterado)"
        if self.is_expired(last, now):
            return None, "aprovacao expirada"
        return last, ""

    def list(self, tenant_id, plan_id=None) -> list:
        items = self.store.list(tenant_id, "approval")
        if plan_id:
            items = [a for a in items if a.get("plan_id") == plan_id]
        return items

    def pending(self, tenant_id) -> list:
        return self.store.list(
            tenant_id, "plan",
            predicate=lambda p: p.get("status") in
            (PlanStatus.PENDING.value, PLAN_WAITING_WINDOW))