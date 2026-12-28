"""Mitigacao/compensacao quando nao ha patch disponivel.

Regras:
- criada a partir da rota `sem_patch` do resolver (ou por decisao do operador);
- justificativa obrigatoria, responsavel, prazo de expiracao e risco aceito
  (sim/nao + quem aceitou);
- aprovada por `approver`/`admin`, com separacao de funcoes;
- expiracao automatica (`expire_scan`) reabre o achado;
- NUNCA marca achado como resolvido: o status do achado vira 'mitigado' com
  prazo, via callback de integracao (`finding_updater`);
- tudo auditado com tenant_id.
"""
from __future__ import annotations

import dataclasses as dc
import datetime as dt

from . import audit as A
from . import rbac
from .audit import AuditLog
from .models import (Mitigation, iso, new_id, parse_iso, utcnow)
from .rbac import AccessDenied

MIT_STATUS_PROPOSED = "proposta"
MIT_STATUS_APPROVED = "aprovada"
MIT_STATUS_REJECTED = "rejeitada"
MIT_STATUS_EXPIRED = "expirada"
MIT_STATUS_CLOSED = "encerrada"

FINDING_MITIGATED = "mitigado"

MITIGATION_TYPES = (
    "desabilitar_servico", "bloquear_porta", "segmentar_rede",
    "endurecer_config", "monitoramento_reforcado", "outro",
)
MIN_JUSTIFICATION = 10
DEFAULT_TTL_DAYS = 30
MAX_TTL_DAYS = 180


class MitigationError(Exception):
    pass


def _parse_dt(text):
    if not text:
        return None
    try:
        return parse_iso(str(text))
    except ValueError:
        return None


class MitigationService:
    def __init__(self, store, audit=None, clock=utcnow, finding_updater=None):
        self.store = store
        self.audit = audit or AuditLog(store)
        self.clock = clock
        self.finding_updater = finding_updater

    # ------------------------------------------------------------ helpers
    def _role(self, role) -> str:
        return getattr(role, "value", str(role))

    def _require(self, role, permission, actor, tenant_id, subject=""):
        try:
            rbac.require(role, permission)
        except AccessDenied as exc:
            self.audit.record(action=A.A_ACCESS_DENIED, actor=actor,
                              role=self._role(role), tenant_id=tenant_id,
                              subject=subject,
                              detail={"acao": "mitigacao", "motivo": str(exc)})
            raise

    def _notify(self, tenant_id, doc, status, detail):
        if not self.finding_updater:
            return
        for fid in doc.get("finding_ids") or []:
            try:
                self.finding_updater(tenant_id, fid, status, detail)
            except Exception:
                continue

    def _deadline(self, now, expires_days=None, expires_at=None) -> dt.datetime:
        if expires_at:
            try:
                deadline = parse_iso(str(expires_at))
            except ValueError as exc:
                raise MitigationError(
                    "expires_at invalido (use ISO 8601 com fuso)") from exc
        else:
            days = (DEFAULT_TTL_DAYS if expires_days is None
                    else int(expires_days))
            if days < 1 or days > MAX_TTL_DAYS:
                raise MitigationError(
                    f"prazo deve estar entre 1 e {MAX_TTL_DAYS} dias")
            deadline = now + dt.timedelta(days=days)
        if deadline <= now:
            raise MitigationError("prazo de expiracao deve estar no futuro")
        return deadline

    def _load(self, tenant_id, mitigation_id) -> dict:
        doc = self.store.get(tenant_id, "mitigation", mitigation_id)
        if doc is None:
            raise MitigationError(f"mitigacao {mitigation_id} nao encontrada")
        return doc

    # -------------------------------------------------------------- criar
    def create(self, tenant_id, *, finding_ids, host, tipo, description,
               justification, actor, role="operator", owner="",
               expires_days=None, expires_at=None, controls=None,
               accepted_risk=False, now=None) -> dict:
        now = now or self.clock()
        self._require(role, rbac.Permission.MITIGATION_CREATE, actor, tenant_id,
                      host or "")
        if not finding_ids:
            raise MitigationError("mitigacao exige ao menos um achado")
        if tipo not in MITIGATION_TYPES:
            raise MitigationError(
                f"tipo de mitigacao invalido: {tipo!r} (use {', '.join(MITIGATION_TYPES)})")
        if not isinstance(description, str) or len(description.strip()) < 5:
            raise MitigationError("descricao obrigatoria (minimo 5 caracteres)")
        if not isinstance(justification, str) or \
                len(justification.strip()) < MIN_JUSTIFICATION:
            raise MitigationError(
                f"justificativa obrigatoria (minimo {MIN_JUSTIFICATION} caracteres)")
        deadline = self._deadline(now, expires_days, expires_at)

        doc = dc.asdict(Mitigation(
            id=new_id("mit"), tenant_id=tenant_id,
            finding_ids=list(finding_ids), host=host or "",
            description=description.strip(), controls=list(controls or []),
            justification=justification.strip(), expires_at=iso(deadline),
            approved_by="", status=MIT_STATUS_PROPOSED,
            created_at=iso(now)))
        doc.update({
            "tipo": tipo, "owner": owner or actor,
            "accepted_risk": bool(accepted_risk), "accepted_by": "",
            "created_by": actor, "approved_at": "", "rejected_reason": "",
            "history": [],
            "events": [{"at": iso(now), "actor": actor, "event": "proposta"}],
        })
        self.store.put(tenant_id, "mitigation", doc, doc["id"])
        self.audit.record(action=A.A_MITIGATION_CREATED, actor=actor,
                          role=self._role(role), tenant_id=tenant_id,
                          subject=doc["id"],
                          detail={"tipo": tipo, "host": host,
                                  "prazo": doc["expires_at"],
                                  "achados": list(finding_ids),
                                  "aceite_risco": bool(accepted_risk)})
        return doc

    # ------------------------------------------------------------ aprovar
    def approve(self, tenant_id, mitigation_id, actor, role="approver",
                accept_risk=None, comment="", now=None) -> dict:
        now = now or self.clock()
        self._require(role, rbac.Permission.MITIGATION_APPROVE, actor, tenant_id,
                      mitigation_id)
        doc = self._load(tenant_id, mitigation_id)
        if doc.get("status") != MIT_STATUS_PROPOSED:
            raise MitigationError(
                f"mitigacao em estado {doc.get('status')} nao pode ser aprovada")
        if not rbac.check_separation(doc.get("created_by", ""), actor):
            self.audit.record(
                action=A.A_ACCESS_DENIED, actor=actor, role=self._role(role),
                tenant_id=tenant_id, subject=mitigation_id,
                detail={"motivo": "separacao de funcoes: criador nao aprova a propria mitigacao"})
            raise MitigationError(
                "separacao de funcoes: criador da mitigacao nao aprova")
        if accept_risk is None:
            accept_risk = bool(doc.get("accepted_risk"))
        doc["accepted_risk"] = bool(accept_risk)
        doc["accepted_by"] = actor if accept_risk else ""
        doc["approved_by"] = actor
        doc["approved_at"] = iso(now)
        doc["status"] = MIT_STATUS_APPROVED
        doc.setdefault("events", []).append({
            "at": iso(now), "actor": actor, "event": "aprovada",
            "aceite_risco": bool(accept_risk), "comentario": comment or ""})
        self.store.put(tenant_id, "mitigation", doc, mitigation_id)
        self.audit.record(action=A.A_MITIGATION_APPROVED, actor=actor,
                          role=self._role(role), tenant_id=tenant_id,
                          subject=mitigation_id,
                          detail={"prazo": doc.get("expires_at"),
                                  "aceite_risco": bool(accept_risk),
                                  "achados": doc.get("finding_ids")})
        # Achado fica 'mitigado' com prazo — nunca 'resolvido'.
        self._notify(tenant_id, doc, FINDING_MITIGATED,
                     {"mitigacao_id": mitigation_id,
                      "prazo": doc.get("expires_at"), "tipo": doc.get("tipo"),
                      "aceite_risco": bool(accept_risk)})
        return doc

    # ------------------------------------------------------------ rejeitar
    def reject(self, tenant_id, mitigation_id, actor, role="approver",
               reason="", now=None) -> dict:
        now = now or self.clock()
        self._require(role, rbac.Permission.MITIGATION_APPROVE, actor, tenant_id,
                      mitigation_id)
        if not isinstance(reason, str) or len(reason.strip()) < MIN_JUSTIFICATION:
            raise MitigationError(
                f"rejeicao exige motivo (minimo {MIN_JUSTIFICATION} caracteres)")
        doc = self._load(tenant_id, mitigation_id)
        if doc.get("status") != MIT_STATUS_PROPOSED:
            raise MitigationError(
                f"mitigacao em estado {doc.get('status')} nao pode ser rejeitada")
        doc["status"] = MIT_STATUS_REJECTED
        doc["rejected_reason"] = reason.strip()
        doc.setdefault("events", []).append({
            "at": iso(now), "actor": actor, "event": "rejeitada",
            "motivo": reason.strip()})
        self.store.put(tenant_id, "mitigation", doc, mitigation_id)
        self.audit.record(action=A.A_MITIGATION_APPROVED, actor=actor,
                          role=self._role(role), tenant_id=tenant_id,
                          subject=mitigation_id,
                          detail={"decisao": "rejeitada", "motivo": reason.strip()})
        return doc

    # ------------------------------------------------------------- renovar
    def renew(self, tenant_id, mitigation_id, actor, role="operator",
              justification="", expires_days=None, expires_at=None,
              now=None) -> dict:
        now = now or self.clock()
        self._require(role, rbac.Permission.MITIGATION_CREATE, actor, tenant_id,
                      mitigation_id)
        doc = self._load(tenant_id, mitigation_id)
        if doc.get("status") not in (MIT_STATUS_APPROVED, MIT_STATUS_EXPIRED):
            raise MitigationError(
                f"mitigacao em estado {doc.get('status')} nao pode ser renovada")
        if not isinstance(justification, str) or \
                len(justification.strip()) < MIN_JUSTIFICATION:
            raise MitigationError(
                f"renovacao exige nova justificativa (minimo {MIN_JUSTIFICATION} caracteres)")
        deadline = self._deadline(now, expires_days, expires_at)
        previous = _parse_dt(doc.get("expires_at"))
        if previous and deadline <= previous:
            raise MitigationError("novo prazo deve ser maior que o prazo anterior")
        doc.setdefault("history", []).append({
            "at": iso(now), "actor": actor, "event": "renovacao",
            "justificativa_anterior": doc.get("justification", ""),
            "prazo_anterior": doc.get("expires_at", ""),
            "prazo_novo": iso(deadline)})
        doc["justification"] = justification.strip()
        doc["expires_at"] = iso(deadline)
        doc["status"] = MIT_STATUS_PROPOSED
        doc["approved_by"] = ""
        doc["approved_at"] = ""
        doc.setdefault("events", []).append({
            "at": iso(now), "actor": actor, "event": "renovacao_proposta"})
        self.store.put(tenant_id, "mitigation", doc, mitigation_id)
        self.audit.record(action=A.A_MITIGATION_CREATED, actor=actor,
                          role=self._role(role), tenant_id=tenant_id,
                          subject=mitigation_id,
                          detail={"evento": "renovacao", "prazo": iso(deadline)})
        return doc

    # ------------------------------------------------- varredura de prazo
    def expire_scan(self, tenant_id, actor="sistema", role="admin",
                    now=None) -> list:
        """Expira mitigacoes aprovadas com prazo vencido e reabre os achados."""
        now = now or self.clock()
        self._require(role, rbac.Permission.MITIGATION_APPROVE, actor, tenant_id,
                      "expire_scan")
        expired = []
        for doc in self.store.list(tenant_id, "mitigation"):
            if doc.get("status") != MIT_STATUS_APPROVED:
                continue
            deadline = _parse_dt(doc.get("expires_at"))
            if deadline is None or deadline >= now:
                continue
            doc["status"] = MIT_STATUS_EXPIRED
            doc.setdefault("events", []).append({
                "at": iso(now), "actor": actor, "event": "expirada"})
            self.store.put(tenant_id, "mitigation", doc, doc["id"])
            self.audit.record(action=A.A_MITIGATION_EXPIRED, actor=actor,
                              role=self._role(role), tenant_id=tenant_id,
                              subject=doc["id"],
                              detail={"host": doc.get("host"),
                                      "prazo": doc.get("expires_at")})
            self._notify(tenant_id, doc, "aberto",
                         {"motivo": "mitigacao_expirada",
                          "mitigacao_id": doc["id"]})
            expired.append({"id": doc["id"], "host": doc.get("host"),
                            "expires_at": doc.get("expires_at"),
                            "finding_ids": doc.get("finding_ids")})
        return expired

    def expiring_soon(self, tenant_id, days=7, now=None) -> list:
        now = now or self.clock()
        limit = now + dt.timedelta(days=int(days))
        out = []
        for doc in self.store.list(tenant_id, "mitigation"):
            if doc.get("status") != MIT_STATUS_APPROVED:
                continue
            deadline = _parse_dt(doc.get("expires_at"))
            if deadline is not None and now <= deadline <= limit:
                out.append(doc)
        return out

    # ------------------------------------------------------------ consulta
    def list(self, tenant_id, status=None, host=None) -> list:
        items = self.store.list(tenant_id, "mitigation")
        if status:
            items = [m for m in items if m.get("status") == status]
        if host:
            items = [m for m in items if m.get("host") == host]
        return items

    def get(self, tenant_id, mitigation_id):
        return self.store.get(tenant_id, "mitigation", mitigation_id)