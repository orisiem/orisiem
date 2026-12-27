"""Score de risco de vulnerabilidade 0–100 — explicável, sem caixa-preta.

Composição (soma dos tetos = 100)::

    CVSS ......... até 35   (score/10 × 35; só rótulo → estimativa sinalizada)
    EPSS ......... até 30   (probabilidade × 25 + percentil × 5)
    CISA KEV ..... até 25   (consta no KEV = 15; ransomware conhecido = +5;
                             urgência de prazo vencido/perto = até +5)
    Exposição .... até 10   (internet 7 / interno 3,5 / isolado 0
                             + criticidade do ativo 0–3)

Ou seja: só chega perto de 100 quem é explorado de verdade, provável
de explorar, grave, exposto — e com prazo estourando.

Dado ausente vale 0 e entra em ``data_gaps`` (não se inventa EPSS/CVSS).
Bandas: ≥85 critical/P1, ≥65 high/P2, ≥45 medium/P3, ≥25 low/P4,
senão informational/P5. SLA sugerido em dias, encurtado pelo prazo KEV.
"""
from __future__ import annotations

import math
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Iterable

from .models import VulnerabilityRecord, VulnFeedError, parse_datetime

_EXPOSURE_ALIASES = {
    "internet": "internet", "external": "internet", "externo": "internet",
    "public": "internet", "publico": "internet", "público": "internet",
    "internal": "internal", "interno": "internal", "lan": "internal",
    "vpn": "internal", "isolated": "isolated", "isolado": "isolated",
    "air-gapped": "isolated", "offline": "isolated",
}
_CRITICALITY_ALIASES = {
    "low": "low", "baixa": "low", "medium": "medium", "media": "medium",
    "média": "medium", "high": "high", "alta": "high",
    "critical": "critical", "critica": "critical", "crítica": "critical",
}
_EXPOSURE_POINTS = {"internet": 7.0, "internal": 3.5, "isolated": 0.0}
_CRITICALITY_POINTS = {"low": 0.0, "medium": 1.0, "high": 2.0, "critical": 3.0}
# Só rótulo de severidade (sem score): ponto médio conservador da faixa.
_LABEL_ESTIMATE = {"critical": 9.0, "high": 7.0, "medium": 5.0, "low": 2.0,
                   "none": 0.0}
_BANDS = [(85, "critical", "P1", 7), (65, "high", "P2", 14),
          (45, "medium", "P3", 30), (25, "low", "P4", 90),
          (0, "informational", "P5", 180)]


@dataclass
class ExposureContext:
    """Onde o ativo vive: exposição de rede + criticidade para o negócio."""
    exposure: str = "internal"          # internet | internal | isolated
    asset_criticality: str = "medium"   # low | medium | high | critical

    def __post_init__(self) -> None:
        """Normaliza exposição/criticidade (aliases PT/EN) ou levanta erro."""
        exposure = _EXPOSURE_ALIASES.get(str(self.exposure).strip().lower())
        if exposure is None:
            raise VulnFeedError(f"exposição inválida: {self.exposure!r} "
                                "(internet/internal/isolated)")
        self.exposure = exposure
        criticality = _CRITICALITY_ALIASES.get(
            str(self.asset_criticality).strip().lower())
        if criticality is None:
            raise VulnFeedError(f"criticidade inválida: {self.asset_criticality!r} "
                                "(low/medium/high/critical)")
        self.asset_criticality = criticality

    @property
    def points(self) -> float:
        """Pontos de exposição + criticidade (0–10)."""
        return _EXPOSURE_POINTS[self.exposure] + \
            _CRITICALITY_POINTS[self.asset_criticality]


@dataclass
class RiskAssessment:
    """Resultado do score: total, banda, prioridade, motivos e lacunas."""
    record_id: str
    score: float                        # 0–100, 1 casa decimal
    band: str                           # critical|high|medium|low|informational
    priority: str                       # P1..P5
    components: dict[str, float]        # cvss/epss/kev/exposure (+kev_urgency)
    reasons: list[str] = field(default_factory=list)
    data_gaps: list[str] = field(default_factory=list)
    sla_days: int = 180
    kev_overdue: bool = False

    def to_dict(self) -> dict[str, Any]:
        """Serializa a avaliação em dict pronto para JSON."""
        return {"id": self.record_id, "score": self.score, "band": self.band,
                "priority": self.priority, "components": dict(self.components),
                "reasons": list(self.reasons), "data_gaps": list(self.data_gaps),
                "sla_days": self.sla_days, "kev_overdue": self.kev_overdue}


def _band(score: float) -> tuple[str, str, int]:
    """Banda, prioridade e SLA correspondentes ao score."""
    for floor, band, priority, sla in _BANDS:
        if score >= floor:
            return band, priority, sla
    return "informational", "P5", 180  # pragma: no cover


def score_risk(record: VulnerabilityRecord,
               exposure: ExposureContext | str | None = None, *,
               asset_criticality: str | None = None,
               now: datetime | None = None) -> RiskAssessment:
    """Pontua um registro. ``now`` injetável p/ testes determinísticos."""
    if isinstance(exposure, ExposureContext):
        context = exposure
        if asset_criticality is not None:
            context = ExposureContext(context.exposure, asset_criticality)
    else:
        context = ExposureContext(exposure or "internal",
                                  asset_criticality or "medium")
    now = parse_datetime(now) or datetime.now(timezone.utc)
    reasons: list[str] = []
    gaps: list[str] = []
    components: dict[str, float] = {}

    # Score quebrado (NaN/inf/fora da faixa, ex.: mutação pós-parse)
    # vale como ausente + lacuna — nunca como máximo por acidente
    # de min()/max() com NaN.
    def _sane(value: float | None, high: float) -> float | None:
        """Número finito dentro de [0, high], ou None."""
        if value is None or isinstance(value, bool):
            return None
        try:
            num = float(value)
        except (TypeError, ValueError):
            return None
        return num if math.isfinite(num) and 0.0 <= num <= high else None

    cvss_score = _sane(record.cvss_score, 10.0)
    epss_score = _sane(record.epss_score, 1.0)
    epss_percentile = _sane(record.epss_percentile, 1.0)

    # --- CVSS (até 35)
    if cvss_score is not None:
        components["cvss"] = round(cvss_score / 10 * 35, 2)
        reasons.append(f"CVSS {cvss_score:.1f} ({record.cvss_severity})")
    elif record.cvss_severity in _LABEL_ESTIMATE:
        estimate = _LABEL_ESTIMATE[record.cvss_severity]
        components["cvss"] = round(estimate / 10 * 35, 2)
        gaps.append("cvss_score ausente (estimado pelo rótulo de severidade)")
        reasons.append(f"severidade '{record.cvss_severity}' sem score CVSS "
                       f"(estimativa {estimate:.1f})")
    else:
        components["cvss"] = 0.0
        gaps.append("cvss ausente")

    # --- EPSS (até 30 = probabilidade 25 + percentil 5)
    if epss_score is not None:
        percentile = epss_percentile or 0.0
        components["epss"] = round(epss_score * 25 + percentile * 5, 2)
        reasons.append(f"EPSS {epss_score:.3f} "
                       f"(percentil {percentile:.3f}) — probabilidade de "
                       "exploração em 30 dias")
        if epss_percentile is None:
            gaps.append("epss_percentile ausente")
    else:
        components["epss"] = 0.0
        gaps.append("epss ausente")

    # --- CISA KEV (15 + 5 ransomware + até 5 de urgência de prazo)
    kev_points = 0.0
    urgency = 0.0
    kev_overdue = False
    days_to_due: int | None = None
    if record.kev:
        kev_points += 15.0
        reasons.append("consta no CISA KEV (exploração conhecida)")
        if record.kev_ransomware:
            kev_points += 5.0
            reasons.append("uso conhecido em campanha de ransomware")
        if record.kev_due_date is not None:
            days_to_due = (record.kev_due_date.date() - now.date()).days
            if days_to_due < 0:
                urgency, kev_overdue = 5.0, True
                reasons.append(f"prazo KEV vencido há {-days_to_due} dia(s)")
            elif days_to_due <= 7:
                urgency = 5.0
                reasons.append(f"prazo KEV em {days_to_due} dia(s)")
            elif days_to_due <= 30:
                urgency = 2.5
                reasons.append(f"prazo KEV em {days_to_due} dia(s)")
    components["kev"] = round(kev_points, 2)
    components["kev_urgency"] = round(urgency, 2)

    # --- Exposição (até 10)
    components["exposure"] = round(context.points, 2)
    reasons.append(f"ativo {context.exposure}, criticidade "
                   f"{context.asset_criticality}")

    total = round(min(100.0, sum(components.values())), 1)
    band, priority, sla = _band(total)
    if record.kev:
        sla = min(sla, 7)
        if days_to_due is not None:
            sla = max(1, min(sla, days_to_due)) if days_to_due >= 0 else 1
    return RiskAssessment(record_id=record.canonical_id, score=total, band=band,
                          priority=priority, components=components,
                          reasons=reasons, data_gaps=gaps, sla_days=sla,
                          kev_overdue=kev_overdue)


def rank_records(records: Iterable[VulnerabilityRecord],
                 exposure: ExposureContext | str | None = None, *,
                 asset_criticality: str | None = None,
                 now: datetime | None = None,
                 ) -> list[tuple[VulnerabilityRecord, RiskAssessment]]:
    """Ordena por risco desc.; desempate KEV > EPSS > CVSS > id."""
    scored = [(record, score_risk(record, exposure,
                                  asset_criticality=asset_criticality, now=now))
              for record in records]
    def _finite(value: float | None) -> float:
        """Valor finito p/ desempate; NaN/inf/ausente vale 0."""
        try:
            num = float(value) if value is not None else 0.0
        except (TypeError, ValueError):
            return 0.0
        return num if math.isfinite(num) else 0.0

    scored.sort(key=lambda pair: (-pair[1].score, not pair[0].kev,
                                  -_finite(pair[0].epss_score),
                                  -_finite(pair[0].cvss_score),
                                  pair[0].canonical_id))
    return scored
