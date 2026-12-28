"""Visao de governanca por tenant.

- dashboard resumido do ciclo de remediacao;
- tenant_id obrigatorio em toda consulta (isolamento multi-tenant);
- RBAC aplicado em cada fluxo: `viewer` so le; `operator` cria plano;
  `approver`/`admin` aprovam e aceitam risco;
- SLA por severidade herdado do scanner (tabela de dias + situacao dos achados).
"""
from __future__ import annotations

import datetime as dt

from . import audit as A
from . import rbac
from .approvals import ApprovalService
from .audit import AuditLog
from .models import (PlanStatus, SLA_DAYS, Severity, iso, parse_iso, utcnow)
from .policy import PLAN_WAITING_WINDOW
from .rbac import AccessDenied, Permission

SEV_BY_VALUE = {s.value: s for s in Severity}
PROXIMOS_DIAS = 3


class GovernanceError(Exception):
    pass


def _parse_dt(text):
    if not text:
        return None
    try:
        return parse_iso(str(text))
    except ValueError:
        return None


def _due(finding):
    """Prazo de SLA do achado: `sla_due` ou first_seen + SLA da severidade."""
    explicit = _parse_dt(finding.get("sla_due"))
    if explicit is not None:
        return explicit
    sev = SEV_BY_VALUE.get(str(finding.get("severity") or "").lower())
    first = _parse_dt(finding.get("first_seen"))
    if sev and first is not None:
        return first + dt.timedelta(days=SLA_DAYS[sev])
    return None


class GovernanceService:
    def __init__(self, store, audit=None, clock=utcnow):
        self.store = store
        self.audit = audit or AuditLog(store)
        self.clock = clock

    # ------------------------------------------------------------ helpers
    def _role(self, role) -> str:
        return getattr(role, "value", str(role))

    def _require_tenant(self, tenant_id):
        if not tenant_id or not str(tenant_id).strip():
            raise GovernanceError("tenant_id obrigatorio")

    def _require(self, role, permission, actor, tenant_id):
        try:
            rbac.require(role, permission)
        except AccessDenied as exc:
            self.audit.record(action=A.A_ACCESS_DENIED, actor=actor,
                              role=self._role(role), tenant_id=tenant_id,
                              detail={"acao": "governanca", "motivo": str(exc)})
            raise

    # --------------------------------------------------------------- SLA
    def sla_summary(self, findings=None, now=None) -> dict:
        """Situacao dos achados por severidade (dados vindos do scanner)."""
        now = now or self.clock()
        table = {s.value: {"dias": SLA_DAYS[s], "abertos": 0, "vencidos": 0,
                           "proximos": 0} for s in Severity}
        out = {"disponivel": findings is not None, "por_severidade": table,
               "vencidos": [], "proximos": []}
        if not findings:
            return out
        for finding in findings:
            sev = str(finding.get("severity") or "medium").lower()
            row = table.setdefault(sev, {"dias": None, "abertos": 0,
                                         "vencidos": 0, "proximos": 0})
            if str(finding.get("status") or "") in ("resolvido", "aceito"):
                continue
            row["abertos"] += 1
            due = _due(finding)
            if due is None:
                continue
            if due < now:
                row["vencidos"] += 1
                out["vencidos"].append(finding.get("id"))
            elif due <= now + dt.timedelta(days=PROXIMOS_DIAS):
                row["proximos"] += 1
                out["proximos"].append(finding.get("id"))
        return out

    # --------------------------------------------------------- dashboard
    def dashboard(self, tenant_id, actor="sistema", role="viewer",
                  findings=None, now=None, expiring_days=7) -> dict:
        self._require_tenant(tenant_id)
        self._require(role, Permission.PLAN_VIEW, actor, tenant_id)
        now = now or self.clock()
        approvals = ApprovalService(self.store, audit=self.audit, clock=self.clock)

        plans = self.store.list(tenant_id, "plan")
        executions = self.store.list(tenant_id, "execution")
        verifications = self.store.list(tenant_id, "verification")
        mitigations = self.store.list(tenant_id, "mitigation")

        planos_por_status: dict = {}
        pendentes, expiradas, sem_correcao = [], [], []
        for plan in plans:
            status = plan.get("status", "?")
            planos_por_status[status] = planos_por_status.get(status, 0) + 1
            if status in (PlanStatus.PENDING.value, PLAN_WAITING_WINDOW):
                pendentes.append({"plan_id": plan.get("id"),
                                  "title": plan.get("title", ""),
                                  "status": status,
                                  "created_by": plan.get("created_by", "")})
            if status == PlanStatus.APPROVED.value:
                last = (plan.get("approvals") or [None])[-1]
                if last is None:
                    expiradas.append({"plan_id": plan.get("id"),
                                      "motivo": "sem_aprovacao"})
                elif approvals.is_expired(last, now):
                    expiradas.append({"plan_id": plan.get("id"),
                                      "motivo": "aprovacao_expirada",
                                      "expira_em": last.get("expires_at")})
            for aviso in (plan.get("risk") or {}).get("avisos", []):
                if aviso.get("tipo") == "sem_correcao":
                    sem_correcao.append({"plan_id": plan.get("id"),
                                         "host": aviso.get("host"),
                                         "finding_id": aviso.get("finding"),
                                         "motivo": aviso.get("motivo")})

        exec_falha = []
        for execution in executions:
            host_status = execution.get("host_status") or {}
            falhos = [h for h, v in host_status.items() if v == "falhou"]
            if execution.get("status") in ("falhou", "parcial") or falhos:
                exec_falha.append({
                    "execution_id": execution.get("id"),
                    "plan_id": execution.get("plan_id"),
                    "status": execution.get("status"),
                    "hosts_falhos": falhos,
                    "aborted_reason": execution.get("aborted_reason", "")})

        mit_expiradas, mit_expirando = [], []
        mit_por_status: dict = {}
        for doc in mitigations:
            status = doc.get("status", "?")
            mit_por_status[status] = mit_por_status.get(status, 0) + 1
            deadline = _parse_dt(doc.get("expires_at"))
            if status == "aprovada" and deadline is not None:
                if deadline < now:
                    mit_expiradas.append({
                        "id": doc.get("id"), "host": doc.get("host"),
                        "expires_at": doc.get("expires_at"),
                        "motivo": "prazo_vencido"})
                elif deadline <= now + dt.timedelta(days=int(expiring_days)):
                    mit_expirando.append({
                        "id": doc.get("id"), "host": doc.get("host"),
                        "expires_at": doc.get("expires_at"),
                        "dias": (deadline - now).days})
            elif status == "expirada":
                mit_expiradas.append({
                    "id": doc.get("id"), "host": doc.get("host"),
                    "expires_at": doc.get("expires_at"), "motivo": "expirada"})

        ver_counts = {"agendado": 0, "confirmado": 0, "reaberto": 0, "outro": 0}
        for record in verifications:
            status = record.get("status")
            ver_counts[status if status in ver_counts else "outro"] += 1

        return {
            "tenant": tenant_id,
            "gerado_em": iso(now),
            "papel_consultado": self._role(role),
            "planos_total": len(plans),
            "planos_por_status": planos_por_status,
            "aprovacoes_pendentes": pendentes,
            "aprovacoes_expiradas": expiradas,
            "execucoes_com_falha": exec_falha,
            "achados_sem_correcao": sem_correcao,
            "mitigacoes_por_status": mit_por_status,
            "mitigacoes_expiradas": mit_expiradas,
            "mitigacoes_expirando": mit_expirando,
            "verificacoes": ver_counts,
            "sla": self.sla_summary(findings, now=now),
        }

    def role_matrix(self) -> dict:
        """Matriz papel -> permissoes (documentacao e conferencia)."""
        return {role.value: sorted(p.value for p in rbac.permissions_for(role))
                for role in rbac.Role}