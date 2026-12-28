"""Política de dimensionamento: limites, histerese, janelas e teto de custo."""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, Optional

from .cost import CostModel, monthly_cost
from .models import ResourceProfile

MODES = ("manual", "auto")


@dataclass(frozen=True)
class LayerLimit:
    """Envelope operacional de uma camada (nós ou GB hot)."""
    minimum: float
    maximum: float
    step: float = 1.0

    def to_dict(self) -> Dict[str, Any]:
        return {"min": self.minimum, "max": self.maximum, "step": self.step}


def default_limits(profile: ResourceProfile) -> Dict[str, LayerLimit]:
    """Envelope derivado do perfil: mínimo = metade (piso 1), máximo = 4x."""
    def for_nodes(spec) -> LayerLimit:
        base = max(1, spec.count)
        return LayerLimit(minimum=float(max(1, base // 2)), maximum=float(base * 4), step=1.0)

    hot = float(profile.storage.hot_gb)
    return {
        "ingest": for_nodes(profile.ingest),
        "index": for_nodes(profile.index),
        "search": for_nodes(profile.search),
        "hot": LayerLimit(minimum=round(hot * 0.5, 1), maximum=round(hot * 4.0, 1),
                          step=round(max(hot * 0.25, 64.0), 1)),
    }


@dataclass
class ScalingPolicy:
    """Política completa do motor. Valores validados no construtor."""
    mode: str = "manual"                 # "manual" | "auto"
    dry_run: bool = True                 # modo seguro: apenas recomenda
    cost_cap_month: float = 25_000.0     # guardrail de FinOps
    currency: str = "USD"

    # gatilhos de subida (qualquer um dispara)
    eps_up_ratio: float = 0.80           # fração da capacidade do perfil
    queue_up: float = 3000.0             # profundidade de fila
    latency_up_ms: float = 1500.0        # latência de ingestão
    cpu_up_pct: float = 80.0
    mem_up_pct: float = 85.0
    disk_up_pct: float = 78.0

    # gatilhos de descida (todos precisam estar satisfeitos — histerese)
    eps_down_ratio: float = 0.35
    queue_down: float = 200.0
    latency_down_ms: float = 400.0
    cpu_down_pct: float = 40.0
    mem_down_pct: float = 60.0
    disk_down_pct: float = 45.0

    # janelas temporais
    stabilization_seconds: int = 300     # sinal precisa persistir por este tempo
    cooldown_seconds: int = 600          # após uma ação, silêncio por este tempo

    # aprovações humanas
    approval_for_scale_down: bool = True
    approval_over_cost_cap: bool = True

    # scale-to-zero (somente perfis de laboratório)
    idle_stop_hours_per_day: float = 0.0

    limits: Dict[str, LayerLimit] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if self.mode not in MODES:
            raise ValueError(f"modo inválido: {self.mode!r} (esperado {MODES})")
        if not self.limits:
            raise ValueError("limits é obrigatório: use default_limits(perfil)")
        for name, lim in self.limits.items():
            if lim.minimum > lim.maximum:
                raise ValueError(f"limites invertidos na camada {name}: {lim.minimum} > {lim.maximum}")
            if lim.step <= 0:
                raise ValueError(f"passo deve ser positivo na camada {name}")
        pairs = (
            ("eps", self.eps_down_ratio, self.eps_up_ratio),
            ("queue", self.queue_down, self.queue_up),
            ("latency", self.latency_down_ms, self.latency_up_ms),
            ("cpu", self.cpu_down_pct, self.cpu_up_pct),
            ("memory", self.mem_down_pct, self.mem_up_pct),
            ("disk", self.disk_down_pct, self.disk_up_pct),
        )
        for name, down, up in pairs:
            if down >= up:
                raise ValueError(
                    f"histerese inválida em {name}: limiar de descida ({down}) deve ser "
                    f"menor que o de subida ({up})")
        if self.stabilization_seconds < 0 or self.cooldown_seconds < 0:
            raise ValueError("janelas de estabilização/cooldown não podem ser negativas")
        if self.cost_cap_month <= 0:
            raise ValueError("teto de custo deve ser positivo")

    def to_dict(self) -> Dict[str, Any]:
        return {
            "mode": self.mode, "dry_run": self.dry_run, "currency": self.currency,
            "cost_cap_month": self.cost_cap_month,
            "eps_up_ratio": self.eps_up_ratio, "eps_down_ratio": self.eps_down_ratio,
            "queue_up": self.queue_up, "queue_down": self.queue_down,
            "latency_up_ms": self.latency_up_ms, "latency_down_ms": self.latency_down_ms,
            "cpu_up_pct": self.cpu_up_pct, "cpu_down_pct": self.cpu_down_pct,
            "mem_up_pct": self.mem_up_pct, "mem_down_pct": self.mem_down_pct,
            "disk_up_pct": self.disk_up_pct, "disk_down_pct": self.disk_down_pct,
            "stabilization_seconds": self.stabilization_seconds,
            "cooldown_seconds": self.cooldown_seconds,
            "approval_for_scale_down": self.approval_for_scale_down,
            "approval_over_cost_cap": self.approval_over_cost_cap,
            "idle_stop_hours_per_day": self.idle_stop_hours_per_day,
            "limits": {k: v.to_dict() for k, v in self.limits.items()},
        }


def default_policy(profile: ResourceProfile, mode: str = "auto", dry_run: bool = True,
                   cost_model: Optional[CostModel] = None) -> ScalingPolicy:
    """Política padrão: envelope do perfil, histerese ampla, teto de 2,5x o custo base."""
    model = cost_model if cost_model is not None else CostModel()
    idle = 8.0 if profile.scale_to_zero_allowed else 0.0
    base_cost = monthly_cost(profile, model, idle).total
    return ScalingPolicy(
        mode=mode, dry_run=dry_run,
        cost_cap_month=round(base_cost * 2.5, 2), currency=model.currency,
        idle_stop_hours_per_day=idle, limits=default_limits(profile),
    )