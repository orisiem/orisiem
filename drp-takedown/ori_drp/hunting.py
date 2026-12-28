# ori_drp/hunting.py
"""Ponte com o Threat Hunting: achado de hunting vira caso DRP com 1 referência."""
from __future__ import annotations

from typing import Any

from .errors import NotFoundError
from .findings import FindingService
from .models import (
    Confidence,
    FindingType,
    Origin,
    Severity,
    utcnow,
)
from .takedown import TakedownService


class HuntingBridge:
    def __init__(self, findings: FindingService, takedown: TakedownService) -> None:
        self.findings = findings
        self.takedown = takedown

    def register_hunting_reference(
        self,
        *,
        system: str,
        hunting_finding_id: str,
        url: str | None = None,
        note: str | None = None,
    ) -> dict[str, Any]:
        return {
            "sistema": system,
            "achado_hunting_id": hunting_finding_id,
            "url": url,
            "nota": note,
            "registrado_em": utcnow(),
        }

    def finding_from_hunting(
        self,
        tenant_id: str,
        finding_type: FindingType,
        title: str,
        *,
        hunting_finding_id: str,
        hunting_system: str = "ORI SIEM / Threat Hunting",
        hunting_url: str | None = None,
        actor: str = "hunter",
        asset_id: str | None = None,
        severity: Severity = Severity.HIGH,
        confidence: Confidence = Confidence.HIGH,
        source_url: str | None = None,
        description: str | None = None,
        indicators: list[str] | None = None,
    ) -> dict[str, Any]:
        ref = self.register_hunting_reference(
            system=hunting_system, hunting_finding_id=hunting_finding_id, url=hunting_url
        )
        return self.findings.record_finding(
            tenant_id,
            finding_type,
            title,
            description=description,
            source=hunting_system,
            source_url=source_url or hunting_url,
            asset_id=asset_id,
            severity=severity,
            confidence=confidence,
            indicators=indicators,
            origin=Origin.HUNTING,
            hunting_ref=ref,
            actor=actor,
        )

    def case_from_hunting(self, tenant_id: str, finding_id: str, actor: str,
                          *, channel_id: str | None = None) -> dict[str, Any]:
        """Abre caso DRP a partir de um achado originado no hunting (1 referência)."""
        finding = self.findings.get(finding_id)
        if finding["tenant_id"] != tenant_id:
            raise NotFoundError(f"achado não pertence ao tenant: {finding_id}")
        return self.takedown.open_case(
            tenant_id,
            finding_id,
            actor,
            channel_id=channel_id,
            origin=Origin.HUNTING,
            hunting_ref=finding.get("hunting_ref"),
        )