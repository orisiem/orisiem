# ori_vulnscan/prioritization.py
"""SSVC e priorizacao final: KEV > SSVC > EPSS + CVSS + exposicao + criticidade."""
from __future__ import annotations

from .models import Criticality, Exposure

SSVC_ACTIONS = ("Track", "Track*", "Attend", "Act")

WEIGHT_KEV = 35.0
WEIGHT_SSVC = {"Act": 25.0, "Attend": 15.0, "Track*": 8.0, "Track": 0.0}
WEIGHT_EPSS = 20.0
WEIGHT_CVSS = 20.0
WEIGHT_EXPOSURE = {Exposure.INTERNET.value: 10.0, Exposure.INTERNAL.value: 4.0,
                   Exposure.ISOLATED.value: 0.0}
WEIGHT_CRITICALITY = {Criticality.CRITICAL.value: 8.0, Criticality.HIGH.value: 6.0,
                      Criticality.MEDIUM.value: 3.0, Criticality.LOW.value: 1.0}

TIER_LIMITS = (("P0", 75.0), ("P1", 50.0), ("P2", 25.0))


def ssvc_action(exploitation: str, automatable: bool, technical_impact: str,
                mission_impact: str = "medium") -> str:
    """Arvore SSVC simplificada (CISA SSVC, decisao de acao em gestao de vulnerabilidade).

    exploitation: 'none' | 'poc' | 'active'
    technical_impact: 'partial' | 'total'
    """
    if exploitation == "active":
        action = "Act" if (automatable or technical_impact == "total") else "Attend"
    elif exploitation == "poc":
        if automatable:
            action = "Act" if technical_impact == "total" else "Attend"
        else:
            action = "Attend" if technical_impact == "total" else "Track*"
    else:
        action = "Track*" if (automatable or technical_impact == "total") else "Track"

    # Ajuste ORI: impacto alto de missao eleva um nivel a acao.
    if mission_impact in ("high", "very_high"):
        index = SSVC_ACTIONS.index(action)
        action = SSVC_ACTIONS[min(index + 1, len(SSVC_ACTIONS) - 1)]
    return action


def ssvc_from_intel(kev: bool, cvss: float | None, has_public_exploit: bool = False) -> str:
    exploitation = "active" if kev else ("poc" if has_public_exploit or (cvss or 0) >= 9.0 else "none")
    technical_impact = "total" if (cvss or 0) >= 7.0 else "partial"
    automatable = (cvss or 0) >= 9.0 or kev
    return ssvc_action(exploitation, automatable, technical_impact)


def compute_priority(*, kev: bool, cvss: float | None, epss: float,
                     ssvc: str, exposure: str, criticality: str) -> tuple:
    """Retorna (score 0-100, tier P0..P3)."""
    score = 0.0
    score += WEIGHT_KEV if kev else 0.0
    score += WEIGHT_SSVC.get(ssvc, 0.0)
    score += WEIGHT_EPSS * max(0.0, min(1.0, epss or 0.0))
    score += WEIGHT_CVSS * max(0.0, min(1.0, (cvss or 0.0) / 10.0))
    score += WEIGHT_EXPOSURE.get(exposure, 0.0)
    score += WEIGHT_CRITICALITY.get(criticality, 0.0)
    score = round(min(100.0, score), 1)
    for tier, limit in TIER_LIMITS:
        if score >= limit:
            return score, tier
    return score, "P3"