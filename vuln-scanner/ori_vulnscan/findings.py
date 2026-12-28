# ori_vulnscan/findings.py
"""Ciclo de vida do achado, SLA por severidade e re-teste."""
from __future__ import annotations

import datetime as dt
import hashlib

from . import audit as A
from .models import (Lifecycle, SLA_DAYS, Severity, iso, new_id, parse_iso, utcnow)

TRANSITIONS = {
    Lifecycle.OPEN: {Lifecycle.IN_PROGRESS, Lifecycle.RETEST, Lifecycle.ACCEPTED, Lifecycle.RESOLVED},
    Lifecycle.IN_PROGRESS: {Lifecycle.RETEST, Lifecycle.ACCEPTED, Lifecycle.OPEN},
    Lifecycle.RETEST: {Lifecycle.RESOLVED, Lifecycle.OPEN, Lifecycle.IN_PROGRESS},
    Lifecycle.ACCEPTED: {Lifecycle.OPEN, Lifecycle.RESOLVED},
    Lifecycle.RESOLVED: {Lifecycle.OPEN},
}


class FindingError(Exception):
    pass


def fingerprint(host: str, port, check_id: str, cves=None) -> str:
    """Impressao digital estavel: dedupe entre familias e entre varreduras.

    Se ha CVE, a identidade e (host, porta, CVE) — a mesma vulnerabilidade
    encontrada por dois checks nao gera dois achados.
    """
    if cves:
        key = f"{host}|{port}|{sorted(cves)[0]}"
    else:
        key = f"{host}|{port}|{check_id}"
    return hashlib.sha256(key.encode("utf-8")).hexdigest()[:24]


class FindingService:
    def __init__(self, store, audit, clock=utcnow):
        self.store = store
        self.audit = audit
        self.clock = clock

    def index(self, tenant_id: str) -> dict:
        return {f["fingerprint"]: f for f in self.store.list(tenant_id, "finding")}

    def upsert(self, tenant_id: str, draft: dict, scan_id: str, actor: str,
               cache: dict | None = None) -> tuple:
        """Retorna (finding_id, 'novo' | 'atualizado' | 'regressao')."""
        now = self.clock()
        cache = cache if cache is not None else self.index(tenant_id)
        current = cache.get(draft["fingerprint"])

        if current is None:
            finding = {
                "id": new_id("fnd"),
                "tenant_id": tenant_id,
                "fingerprint": draft["fingerprint"],
                "check_id": draft["check_id"],
                "title": draft["title"],
                "family": draft["family"],
                "severity": draft["severity"],
                "host": draft["host"],
                "port": draft["port"],
                "service": draft.get("service", ""),
                "asset_id": draft.get("asset_id"),
                "exposure": draft.get("exposure", "internal"),
                "criticality": draft.get("criticality", "medium"),
                "status": Lifecycle.OPEN.value,
                "first_seen": iso(now),
                "last_seen": iso(now),
                "sla_due": iso(now + dt.timedelta(days=SLA_DAYS[Severity(draft["severity"])])),
                "closed_at": None,
                "accepted_reason": None,
                "evidence": draft.get("evidence", {}),
                "cves": draft.get("cves", []),
                "cvss": draft.get("cvss"),
                "epss": draft.get("epss"),
                "kev": draft.get("kev", False),
                "ssvc": draft.get("ssvc"),
                "priority_score": draft.get("priority_score", 0.0),
                "priority_tier": draft.get("priority_tier", "P3"),
                "remediation": draft.get("remediation", ""),
                "references": draft.get("references", []),
                "scan_id": scan_id,
                "events": [{"at": iso(now), "actor": actor, "event": "aberto"}],
            }
            self.store.put(tenant_id, "finding", finding, finding["id"])
            cache[finding["fingerprint"]] = finding
            self.audit.record(action=A.A_FINDING_OPEN, actor=actor, tenant_id=tenant_id,
                              subject=finding["id"],
                              detail={"check": finding["check_id"], "host": finding["host"],
                                      "port": finding["port"], "tier": finding["priority_tier"]})
            return finding["id"], "novo"

        severity = draft["severity"]
        if current["status"] == Lifecycle.RESOLVED.value:
            current["status"] = Lifecycle.OPEN.value
            current["closed_at"] = None
            current["sla_due"] = iso(now + dt.timedelta(days=SLA_DAYS[Severity(severity)]))
            current["events"].append({"at": iso(now), "actor": actor,
                                      "event": "reaberto_por_regressao"})
            outcome = "regressao"
        elif current["severity"] != severity:
            current["severity"] = severity
            current["sla_due"] = iso(
                parse_iso(current["first_seen"]) + dt.timedelta(days=SLA_DAYS[Severity(severity)]))
            current["events"].append({"at": iso(now), "actor": actor,
                                      "event": "severidade_alterada", "para": severity})
            outcome = "atualizado"
        else:
            outcome = "atualizado"

        current["last_seen"] = iso(now)
        current["sql_dummy"] = None
        current.pop("sql_dummy", None)
        for key in ("title", "evidence", "cves", "cvss", "epss", "kev", "ssvc",
                    "priority_score", "priority_tier", "remediation", "references",
                    "scan_id", "asset_id", "exposure", "criticality"):
            if key in draft:
                current[key] = draft[key]
        self.store.put(tenant_id, "finding", current, current["id"])
        self.audit.record(action=A.A_FINDING_UPDATE, actor=actor, tenant_id=tenant_id,
                          subject=current["id"], detail={"resultado": outcome})
        return current["id"], outcome

    def transition(self, tenant_id: str, finding_id: str, to_status: str, actor: str,
                   justification: str | None = None, note: str = "") -> dict:
        finding = self.store.get(tenant_id, "finding", finding_id)
        if finding is None:
            raise FindingError(f"achado {finding_id} nao encontrado")
        target = Lifecycle(to_status)
        current = Lifecycle(finding["status"])
        if target not in TRANSITIONS[current]:
            raise FindingError(f"transicao invalida: {current.value} -> {target.value}")
        now = self.clock()
        if target is Lifecycle.ACCEPTED:
            if not justification or len(justification.strip()) < 10:
                raise FindingError("aceite de risco exige justificativa com pelo menos 10 caracteres")
            finding["accepted_reason"] = justification.strip()
        if target is Lifecycle.RESOLVED:
            finding["closed_at"] = iso(now)
        if target is Lifecycle.OPEN:
            finding["closed_at"] = None
            finding["accepted_reason"] = None
        finding["status"] = target.value
        finding.setdefault("events", []).append({
            "at": iso(now), "actor": actor, "event": "transicao",
            "de": current.value, "para": target.value,
            "justificativa": justification or "", "nota": note,
        })
        self.store.put(tenant_id, "finding", finding, finding_id)
        self.audit.record(action=A.A_FINDING_STATE, actor=actor, tenant_id=tenant_id,
                          subject=finding_id,
                          detail={"de": current.value, "para": target.value,
                                  "justificativa": justification or ""})
        return finding

    def auto_resolve_retested(self, tenant_id: str, scan_id: str, seen: set,
                              actor: str, cache: dict) -> list:
        """Achados em re-teste que nao reapareceram no scan sao resolvidos."""
        resolved = []
        now = self.clock()
        for fp, finding in list(cache.items()):
            if fp in seen:
                continue
            if finding["status"] != Lifecycle.RETEST.value:
                continue
            finding["status"] = Lifecycle.RESOLVED.value
            finding["closed_at"] = iso(now)
            finding.setdefault("events", []).append({
                "at": iso(now), "actor": actor, "event": "resolvido_por_reteste",
                "scan_id": scan_id,
            })
            self.store.put(tenant_id, "finding", finding, finding["id"])
            self.audit.record(action=A.A_FINDING_STATE, actor=actor, tenant_id=tenant_id,
                              subject=finding["id"],
                              detail={"de": "re_teste", "para": "resolvido", "scan_id": scan_id})
            resolved.append(finding["id"])
        return resolved

    def list(self, tenant_id: str, status: str | None = None,
             tier: str | None = None) -> list:
        items = self.store.list(tenant_id, "finding")
        if status:
            items = [f for f in items if f["status"] == status]
        if tier:
            items = [f for f in items if f["priority_tier"] == tier]
        items.sort(key=lambda f: (-float(f.get("priority_score", 0)), f["id"]))
        return items

    def sla_overdue(self, tenant_id: str) -> list:
        now = self.clock()
        out = []
        for finding in self.store.list(tenant_id, "finding"):
            if finding["status"] in (Lifecycle.RESOLVED.value, Lifecycle.ACCEPTED.value):
                continue
            if parse_iso(finding["sla_due"]) < now:
                out.append(finding)
        return sorted(out, key=lambda f: f["sla_due"])