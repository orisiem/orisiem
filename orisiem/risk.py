"""Scoring de risco auditavel (0-100)."""
from __future__ import annotations

SEVERITY_STRENGTH: dict[str, int] = {
    "info": 30, "low": 45, "medium": 65, "high": 85, "critical": 95,
}


def _clamp(value: float) -> float:
    return max(0.0, min(100.0, float(value)))


def incident_score(detection: float, criticality: float, scope: float,
                   corroboration: float, cti: float) -> int:
    """30% deteccao + 25% criticidade + 20% escopo + 15% corroboracao + 10% CTI."""
    total = (
        0.30 * _clamp(detection)
        + 0.25 * _clamp(criticality)
        + 0.20 * _clamp(scope)
        + 0.15 * _clamp(corroboration)
        + 0.10 * _clamp(cti)
    )
    return int(round(total))


def band(score: int) -> str:
    """Faixa textual do score: critical >=85, high >=70, medium >=45, low abaixo."""
    if score >= 85:
        return "critical"
    if score >= 70:
        return "high"
    if score >= 45:
        return "medium"
    return "low"


def exposure_score(criticality: float, exposure: float, cvss: float | None,
                   kev: bool = False, epss: float | None = None) -> int:
    """30% criticidade + 25% exposicao + 20% CVSS + 25% evidencia de exploracao."""
    exploit = 100.0 if kev else (100.0 * epss if epss is not None else 0.0)
    cvss_norm = (_clamp(cvss) / 10.0) * 100.0 if cvss is not None else 0.0
    total = (
        0.30 * _clamp(criticality)
        + 0.25 * _clamp(exposure)
        + 0.20 * cvss_norm
        + 0.25 * _clamp(exploit)
    )
    return int(round(total))
