# ori_drp/findings.py
"""Achados (findings): registro, tipificação, escore e correlação com ativos."""
from __future__ import annotations

from typing import Any

from .errors import NotFoundError, ValidationError
from .models import (
    Confidence,
    Criticality,
    Finding,
    FindingType,
    Origin,
    Severity,
    new_id,
    utcnow,
)
from .store import Store

SEVERITY_WEIGHT: dict[Severity, float] = {
    Severity.CRITICAL: 100.0,
    Severity.HIGH: 75.0,
    Severity.MEDIUM: 50.0,
    Severity.LOW: 25.0,
    Severity.INFO: 5.0,
}
CONFIDENCE_FACTOR: dict[Confidence, float] = {
    Confidence.HIGH: 1.0,
    Confidence.MEDIUM: 0.75,
    Confidence.LOW: 0.5,
}
CRITICALITY_FACTOR: dict[Criticality, float] = {
    Criticality.HIGH: 1.0,
    Criticality.MEDIUM: 0.75,
    Criticality.LOW: 0.5,
}


def compute_score(severity: Severity, confidence: Confidence, criticality: Criticality) -> float:
    """Escore 0–100 = peso da severidade × confiança × criticidade do ativo."""
    return round(
        SEVERITY_WEIGHT[severity] * CONFIDENCE_FACTOR[confidence] * CRITICALITY_FACTOR[criticality],
        2,
    )


class FindingService:
    def __init__(self, store: Store) -> None:
        self.store = store

    def record_finding(
        self,
        tenant_id: str,
        finding_type: FindingType,
        title: str,
        *,
        description: str | None = None,
        source: str | None = None,
        source_url: str | None = None,
        asset_id: str | None = None,
        severity: Severity = Severity.MEDIUM,
        confidence: Confidence = Confidence.MEDIUM,
        indicators: list[str] | None = None,
        origin: Origin = Origin.MONITORING,
        hunting_ref: dict[str, Any] | None = None,
        personal_data: bool = False,
        actor: str = "sistema",
        notes: str | None = None,
    ) -> dict[str, Any]:
        if self.store.get("tenants", tenant_id) is None:
            raise NotFoundError(f"tenant não encontrado: {tenant_id}")
        if not title or not title.strip():
            raise ValidationError("Título do achado é obrigatório.")

        criticality = Criticality.MEDIUM
        if asset_id:
            asset = self.store.require("protected_assets", asset_id, "ativo")
            if asset["tenant_id"] != tenant_id:
                raise NotFoundError(f"ativo não pertence ao tenant: {asset_id}")
            criticality = Criticality(asset["criticality"])

        score = compute_score(severity, confidence, criticality)
        finding = Finding(
            id=new_id("ach"),
            tenant_id=tenant_id,
            finding_type=finding_type,
            title=title.strip(),
            description=description,
            source=source,
            source_url=source_url,
            asset_id=asset_id,
            severity=severity,
            confidence=confidence,
            score=score,
            origin=origin,
            hunting_ref=hunting_ref,
            indicators=indicators or [],
            personal_data=personal_data,
            created_by=actor,
            created_at=utcnow(),
            notes=notes,
        )
        self.store.insert("findings", finding.to_row())
        self.store.audit(actor=actor, action="achado.registrado", entity="finding",
                         entity_id=finding.id, tenant_id=tenant_id,
                         payload={"tipo": finding_type.value, "severidade": severity.value,
                                  "score": score, "origem": origin.value})
        self.store.commit()
        return self.get(finding.id)

    def get(self, finding_id: str) -> dict[str, Any]:
        return self.store.require("findings", finding_id, "achado")

    def list(self, tenant_id: str, *, origin: Origin | None = None) -> list[dict[str, Any]]:
        if origin:
            return self.store.query(
                "SELECT * FROM findings WHERE tenant_id = ? AND origin = ? ORDER BY score DESC",
                (tenant_id, origin.value),
            )
        return self.store.query(
            "SELECT * FROM findings WHERE tenant_id = ? ORDER BY score DESC, created_at DESC",
            (tenant_id,),
        )

    def update_triage(self, finding_id: str, *, severity: Severity | None = None,
                      confidence: Confidence | None = None, notes: str | None = None,
                      actor: str) -> dict[str, Any]:
        """Ajuste humano de severidade/confiança após triagem."""
        finding = self.get(finding_id)
        fields: dict[str, Any] = {}
        new_sev = severity or Severity(finding["severity"])
        new_conf = confidence or Confidence(finding["confidence"])
        fields["severity"] = new_sev.value
        fields["confidence"] = new_conf.value
        criticality = Criticality.MEDIUM
        if finding["asset_id"]:
            asset = self.store.get("protected_assets", finding["asset_id"])
            if asset:
                criticality = Criticality(asset["criticality"])
        fields["score"] = compute_score(new_sev, new_conf, criticality)
        if notes is not None:
            fields["notes"] = notes
        self.store.update("findings", "id", finding_id, fields)
        self.store.audit(actor=actor, action="achado.retriado", entity="finding",
                         entity_id=finding_id, tenant_id=finding["tenant_id"],
                         payload={"severidade": new_sev.value, "confianca": new_conf.value,
                                  "score": fields["score"]})
        self.store.commit()
        return self.get(finding_id)