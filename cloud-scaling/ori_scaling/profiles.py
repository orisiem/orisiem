"""Catálogo de perfis manuais de infraestrutura (Lab → Enterprise)."""
from __future__ import annotations

from typing import Any, Dict, List, Optional, Tuple

from .capacity import capacity_report
from .cost import CostModel, monthly_cost
from .models import NodeSpec, ResourceProfile, StorageSpec

GB = 1.0
TB = 1024.0

PROFILES: Dict[str, ResourceProfile] = {
    "lab": ResourceProfile(
        slug="lab", name="Laboratório", tier=0,
        description="Estudo, PoC e treinamento. Permite scale-to-zero fora do expediente.",
        use_case="PoC, laboratório, demonstração, curso",
        ingest=NodeSpec(vcpu=2, ram_gb=4, count=1),
        index=NodeSpec(vcpu=4, ram_gb=16, count=1),
        search=NodeSpec(vcpu=2, ram_gb=8, count=1),
        storage=StorageSpec(hot_gb=200 * GB, cold_gb=1 * TB, frozen_gb=5 * TB,
                            hot_retention_days=7, cold_retention_days=30),
        scale_to_zero_allowed=True,
    ),
    "pequeno": ResourceProfile(
        slug="pequeno", name="Pequeno", tier=1,
        description="Operação de um único site com retenção curta e time pequeno.",
        use_case="Empresa pequena, filial, SOC de 1 turno",
        ingest=NodeSpec(vcpu=4, ram_gb=8, count=1),
        index=NodeSpec(vcpu=8, ram_gb=32, count=2),
        search=NodeSpec(vcpu=4, ram_gb=16, count=1),
        storage=StorageSpec(hot_gb=1 * TB, cold_gb=5 * TB, frozen_gb=20 * TB,
                            hot_retention_days=7, cold_retention_days=30),
    ),
    "medio": ResourceProfile(
        slug="medio", name="Médio", tier=2,
        description="SOC interno com múltiplas fontes, painéis simultâneos e retenção regulatória.",
        use_case="SOC interno, MSP pequena, ambiente multi-site",
        ingest=NodeSpec(vcpu=8, ram_gb=16, count=2),
        index=NodeSpec(vcpu=16, ram_gb=64, count=4),
        search=NodeSpec(vcpu=8, ram_gb=32, count=2),
        storage=StorageSpec(hot_gb=4 * TB, cold_gb=20 * TB, frozen_gb=80 * TB,
                            hot_retention_days=7, cold_retention_days=30),
    ),
    "grande": ResourceProfile(
        slug="grande", name="Grande", tier=3,
        description="SOC 24x7 com alto volume, correlação e múltiplas equipes de analistas.",
        use_case="SOC 24x7, MSSP média, ambiente crítico",
        ingest=NodeSpec(vcpu=8, ram_gb=16, count=4),
        index=NodeSpec(vcpu=16, ram_gb=64, count=8),
        search=NodeSpec(vcpu=16, ram_gb=64, count=3),
        storage=StorageSpec(hot_gb=12 * TB, cold_gb=60 * TB, frozen_gb=240 * TB,
                            hot_retention_days=7, cold_retention_days=30),
    ),
    "enterprise": ResourceProfile(
        slug="enterprise", name="Enterprise", tier=4,
        description="MSSP/SOC de grande porte, multi-tenant, picos sazonais e retenção longa.",
        use_case="MSSP, SOC corporativo, multi-tenant",
        ingest=NodeSpec(vcpu=16, ram_gb=32, count=8),
        index=NodeSpec(vcpu=32, ram_gb=128, count=16),
        search=NodeSpec(vcpu=32, ram_gb=128, count=6),
        storage=StorageSpec(hot_gb=40 * TB, cold_gb=200 * TB, frozen_gb=800 * TB,
                            hot_retention_days=7, cold_retention_days=30),
    ),
}

PROFILE_ORDER: Tuple[str, ...] = ("lab", "pequeno", "medio", "grande", "enterprise")


def get_profile(name_or_slug: str) -> ResourceProfile:
    """Resolve um perfil por slug ou nome, sem diferença de caixa/acento."""
    key = (name_or_slug or "").strip().lower()
    if key in PROFILES:
        return PROFILES[key]
    for profile in PROFILES.values():
        if key == profile.name.lower():
            return profile
    raise KeyError(f"perfil desconhecido: {name_or_slug!r}. Opções: {', '.join(PROFILE_ORDER)}")


def profile_summary(profile: ResourceProfile, cost_model: Optional[CostModel] = None) -> Dict[str, Any]:
    """Resumo completo de um perfil: recursos, capacidade e custo mensal estimado."""
    cap = capacity_report(profile)
    cost = monthly_cost(profile, cost_model)
    return {
        "slug": profile.slug, "name": profile.name, "tier": profile.tier,
        "description": profile.description, "use_case": profile.use_case,
        "scale_to_zero_allowed": profile.scale_to_zero_allowed,
        "ingest": profile.ingest.to_dict(), "index": profile.index.to_dict(),
        "search": profile.search.to_dict(),
        "storage_tb": profile.storage.to_dict(),
        "capacity": {"eps": round(cap.eps_max, 1), "gb_per_day": round(cap.gb_per_day, 2),
                     "bottleneck": cap.eps_bottleneck,
                     "overall_bottleneck": cap.overall_bottleneck},
        "monthly_cost": round(cost.total, 2), "currency": cost.currency,
        "cost_per_10k_eps": round(cost.total / max(cap.eps_max, 1.0) * 10_000.0, 2),
        "cost_breakdown": cost.to_dict(),
    }


def profile_table(cost_model: Optional[CostModel] = None) -> List[Dict[str, Any]]:
    return [profile_summary(PROFILES[slug], cost_model) for slug in PROFILE_ORDER]