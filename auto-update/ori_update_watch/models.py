"""Modelos de dados canonicos do verificador de atualizacoes."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any

SEVERITIES = ("critical", "high", "medium", "low", "info")
SEVERITY_ORDER = {name: idx for idx, name in enumerate(SEVERITIES)}

KIND_FALHA = "falha"
KIND_BUG = "bug"
KIND_VULN = "vulnerabilidade"
KIND_OVERLOAD = "sobrecarga"
KIND_OUTDATED = "desatualizado"
KIND_SECURITY = "seguranca"
KIND_NEW_COMPONENT = "componente_novo"
KIND_IMPROVEMENT = "melhoria"
KIND_DOWNGRADE = "downgrade"
KIND_REVERTED = "revertido"


@dataclass
class Finding:
    """Achado normalizado (item de pendencia)."""

    id: str
    kind: str
    severity: str
    component: str
    description: str
    fix_available: bool = False
    recommended_action: str = ""
    source: str = ""
    payload: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class PlanItem:
    """Item do plano de atualizacao ordenado."""

    phase: str
    kind: str
    component: str
    severity: str
    description: str
    action: str
    est_minutes: float = 1.0
    reversible: bool = True
    executable: bool = True
    source_id: str = ""
    payload: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)