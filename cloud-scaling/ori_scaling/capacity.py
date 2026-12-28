"""Estimativa de capacidade suportada por um perfil de infraestrutura.

Regras públicas de dimensionamento:
  eps_camada   = vcpu_do_no x quantidade_de_nos x EPS_POR_VCPU
  eps_max      = mínimo entre as camadas (o gargalo do conjunto)
  GB/dia       = eps_max x 86.400 x bytes_médios_do_evento / 1e9
  GB/dia (hot) = hot_gb / dias_de_retencao_hot
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Dict

from .models import Layer, ResourceProfile

EPS_PER_VCPU: Dict[str, float] = {"ingest": 450.0, "index": 120.0, "search": 350.0}
AVG_EVENT_BYTES: float = 900.0
SECONDS_PER_DAY: float = 86_400.0
BYTES_PER_GB: float = 1_000_000_000.0


@dataclass
class CapacityReport:
    eps_per_layer: Dict[str, float]
    eps_max: float
    eps_bottleneck: str
    gb_per_day: float
    gb_per_day_by_eps: float
    gb_per_day_by_storage: float
    hot_retention_days: int
    overall_bottleneck: str

    def to_dict(self) -> Dict[str, Any]:
        return {
            "eps_per_layer": {k: round(v, 1) for k, v in self.eps_per_layer.items()},
            "eps_max": round(self.eps_max, 1),
            "eps_bottleneck": self.eps_bottleneck,
            "gb_per_day": round(self.gb_per_day, 2),
            "gb_per_day_by_eps": round(self.gb_per_day_by_eps, 2),
            "gb_per_day_by_storage": round(self.gb_per_day_by_storage, 2),
            "hot_retention_days": self.hot_retention_days,
            "overall_bottleneck": self.overall_bottleneck,
        }


def capacity_report(profile: ResourceProfile) -> CapacityReport:
    eps_per_layer: Dict[str, float] = {}
    for name in ("ingest", "index", "search"):
        spec = getattr(profile, name)
        eps_per_layer[name] = spec.vcpu * spec.count * EPS_PER_VCPU[name]

    values = list(eps_per_layer.values())
    eps_max = min(values) if values else 0.0
    eps_bottleneck = min(eps_per_layer, key=lambda k: eps_per_layer[k]) if eps_per_layer else "none"

    by_eps = eps_max * SECONDS_PER_DAY * AVG_EVENT_BYTES / BYTES_PER_GB
    retention = max(1, int(profile.storage.hot_retention_days))
    by_storage = profile.storage.hot_gb / retention
    overall = eps_bottleneck if by_eps <= by_storage else Layer.HOT.value

    return CapacityReport(
        eps_per_layer=eps_per_layer, eps_max=eps_max, eps_bottleneck=eps_bottleneck,
        gb_per_day=min(by_eps, by_storage), gb_per_day_by_eps=by_eps,
        gb_per_day_by_storage=by_storage, hot_retention_days=retention,
        overall_bottleneck=overall,
    )