"""Modelo de custo mensal estimado — preços de referência configuráveis.

Os valores padrão servem apenas para estimativa comparativa entre perfis e
para o guardrail de teto. NÃO são tabela de nenhum fornecedor: substitua
pelos preços do contrato vigente (CostModel é imutável, troque o objeto).
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Dict, Optional

from .models import NodeSpec, ResourceProfile

HOURS_PER_MONTH: float = 720.0
DAYS_PER_MONTH: float = 30.0


@dataclass(frozen=True)
class CostModel:
    currency: str = "USD"
    vcpu_month: float = 30.0        # por vCPU ligada/mês
    ram_gb_month: float = 7.0       # por GB de RAM ligada/mês
    node_base_month: float = 60.0   # base por nó (SO, agente, orquestração)
    hot_gb_month: float = 0.20      # GB/mês em armazenamento quente
    cold_gb_month: float = 0.03     # GB/mês em armazenamento frio
    frozen_gb_month: float = 0.008  # GB/mês em arquivo congelado

    def to_dict(self) -> Dict[str, Any]:
        return dict(self.__dict__)


@dataclass
class CostBreakdown:
    currency: str
    compute: Dict[str, float]
    storage: Dict[str, float]
    total: float
    idle_stop_hours_per_day: float = 0.0
    idle_savings: float = 0.0

    def to_dict(self) -> Dict[str, Any]:
        return {
            "currency": self.currency,
            "compute": {k: round(v, 2) for k, v in self.compute.items()},
            "storage": {k: round(v, 2) for k, v in self.storage.items()},
            "total": round(self.total, 2),
            "idle_stop_hours_per_day": self.idle_stop_hours_per_day,
            "idle_savings": round(self.idle_savings, 2),
        }


def node_cost(spec: NodeSpec, model: CostModel, idle_stop_hours_per_day: float = 0.0) -> float:
    """Custo mensal de uma camada de nós; idle_stop_hours_per_day modela scale-to-zero."""
    if spec.count <= 0:
        return 0.0
    stopped_hours = min(max(idle_stop_hours_per_day, 0.0), 24.0) * DAYS_PER_MONTH
    factor = max(0.0, (HOURS_PER_MONTH - stopped_hours) / HOURS_PER_MONTH)
    per_node = model.node_base_month + (
        spec.vcpu * model.vcpu_month + spec.ram_gb * model.ram_gb_month) * factor
    return per_node * spec.count


def monthly_cost(profile: ResourceProfile, model: Optional[CostModel] = None,
                 idle_stop_hours_per_day: float = 0.0) -> CostBreakdown:
    model = model if model is not None else CostModel()
    compute = {name: node_cost(getattr(profile, name), model, idle_stop_hours_per_day)
               for name in ("ingest", "index", "search")}
    storage = {
        "hot": profile.storage.hot_gb * model.hot_gb_month,
        "cold": profile.storage.cold_gb * model.cold_gb_month,
        "frozen": profile.storage.frozen_gb * model.frozen_gb_month,
    }
    total = sum(compute.values()) + sum(storage.values())
    baseline = sum(node_cost(getattr(profile, name), model, 0.0)
                   for name in ("ingest", "index", "search"))
    return CostBreakdown(currency=model.currency, compute=compute, storage=storage, total=total,
                         idle_stop_hours_per_day=idle_stop_hours_per_day,
                         idle_savings=baseline - sum(compute.values()))