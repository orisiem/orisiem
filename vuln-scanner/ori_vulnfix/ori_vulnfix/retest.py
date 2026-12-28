"""Re-teste: fecha ou reabre o achado com base em nova varredura.

Nunca marca resolvido por declaracao: o fechamento so existe quando o novo
scan (ori_vulnscan) nao encontra mais o achado. Se o achado continuar
presente, ele e reaberto (em_correcao -> aberto) com motivo.

O retorno ao ciclo de vida do scanner acontece por `finding_updater`, um
callback fornecido pela camada de integracao (PARTE 4):
    finding_updater(tenant_id, finding_id, novo_status, detalhe)
Sem o callback, o Verification registra `resolved`/`reopened` para que a
integracao aplique depois.
"""
from __future__ import annotations

import dataclasses as dc

from . import audit as A
from .audit import AuditLog
from .models import PlanStatus, Verification, iso, new_id, utcnow

VER_AGENDADO = "agendado"
VER_CONFIRMADO = "confirmado"
VER_REABERTO = "reaberto"

PLAN_ALLOWED = (PlanStatus.EXECUTED.value, PlanStatus.PARTIAL.value,
                PlanStatus.VERIFIED.value)


class RetestError(Exception):
    pass


class RetestService:
    def __init__(self, store, audit=None, clock=utcnow, finding_updater=None):
        self.store = store
        self.audit = audit or AuditLog(store)
        self.clock = clock
        self.finding_updater = finding_updater

    def _load(self, tenant_id, plan_id) -> dict:
        plan = self.store.get(tenant_id, "plan", plan_id)
        if plan is None:
            raise RetestError(f"plano {plan_id} nao encontrado")
        return plan

    # ----------------------------------------------------------- agendar
    def schedule(self, tenant_id, plan_id, actor, note="", now=None) -> dict:
        now = now or self.clock()
        plan = self._load(tenant_id, plan_id)
        if plan.get("status") not in PLAN_ALLOWED:
            raise RetestError(
                f"re-teste exige plano executado (estado atual: "
                f"{plan.get('status')})")
        record = dc.asdict(Verification(
            id=new_id("ver"), plan_id=plan_id, tenant_id=tenant_id, at=iso(now),
            actor=actor, scan_id="", confirmed=False, still_present=[],
            reopened=[], note=note or ""))
        record["status"] = VER_AGENDADO
        record["resolved"] = []
        record["findings"] = []
        self.store.put(tenant_id, "verification", record, record["id"])
        self.audit.record(action=A.A_RETEST, actor=actor, tenant_id=tenant_id,
                          subject=plan_id,
                          detail={"verification": record["id"],
                                  "status": VER_AGENDADO})
        return record

    # ---------------------------------------------------- registrar scan
    def register_result(self, tenant_id, plan_id, scan_id, findings, actor,
                        note="", now=None) -> dict:
        now = now or self.clock()
        if not scan_id:
            raise RetestError("registro de re-teste exige o id do novo scan")
        plan = self._load(tenant_id, plan_id)
        if plan.get("status") not in PLAN_ALLOWED:
            raise RetestError(
                f"re-teste exige plano executado (estado atual: "
                f"{plan.get('status')})")

        by_id = {}
        for item in findings or []:
            doc = (dict(item) if isinstance(item, dict)
                   else dict(getattr(item, "__dict__", {})))
            if doc.get("id"):
                by_id[doc["id"]] = doc

        plan_findings = list(plan.get("finding_ids") or [])
        resolved, still, details = [], [], []
        for fid in plan_findings:
            doc = by_id.get(fid)
            if doc is None:
                resolved.append(fid)
                details.append({"finding_id": fid, "fingerprint": "",
                                "status": "ausente"})
            else:
                still.append(fid)
                details.append({"finding_id": fid,
                                "fingerprint": doc.get("fingerprint", ""),
                                "status": "presente"})

        confirmed = bool(plan_findings) and not still
        record = dc.asdict(Verification(
            id=new_id("ver"), plan_id=plan_id, tenant_id=tenant_id, at=iso(now),
            actor=actor, scan_id=str(scan_id), confirmed=confirmed,
            still_present=still, reopened=list(still), note=note or ""))
        record["resolved"] = resolved
        record["findings"] = details
        record["status"] = VER_CONFIRMADO if confirmed else VER_REABERTO
        self.store.put(tenant_id, "verification", record, record["id"])

        plan["retest"] = {"scan_id": str(scan_id), "confirmed": confirmed,
                          "at": iso(now), "still_present": still,
                          "resolved": resolved,
                          "verification_id": record["id"]}
        if confirmed:
            plan["status"] = PlanStatus.VERIFIED.value
            plan["verified_at"] = iso(now)
        elif still and resolved:
            plan["status"] = PlanStatus.PARTIAL.value
        self.store.put(tenant_id, "plan", plan, plan_id)

        if self.finding_updater:
            for fid in resolved:
                self.finding_updater(tenant_id, fid, "resolvido",
                                     {"scan_id": scan_id, "plan_id": plan_id,
                                      "origem": "reteste"})
            for fid in still:
                self.finding_updater(tenant_id, fid, "aberto",
                                     {"scan_id": scan_id, "plan_id": plan_id,
                                      "origem": "reteste",
                                      "motivo": "reaberto_por_reteste"})

        self.audit.record(action=A.A_RETEST, actor=actor, tenant_id=tenant_id,
                          subject=plan_id,
                          detail={"verification": record["id"],
                                  "scan_id": str(scan_id),
                                  "confirmado": confirmed,
                                  "resolvidos": len(resolved),
                                  "reabertos": len(still)})
        for fid in still:
            self.audit.record(action=A.A_RETEST_REOPEN, actor=actor,
                              tenant_id=tenant_id, subject=fid,
                              detail={"plan_id": plan_id, "scan_id": str(scan_id),
                                      "motivo": "achado presente no novo scan"})
        return record

    def list(self, tenant_id, plan_id=None) -> list:
        items = self.store.list(tenant_id, "verification")
        if plan_id:
            items = [v for v in items if v.get("plan_id") == plan_id]
        return items