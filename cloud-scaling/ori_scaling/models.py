"""ori_scaling — modelos de domínio (stdlib apenas)."""
from __future__ import annotations

from dataclasses import dataclass, field, replace
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Dict, List, Optional, Tuple


def utcnow() -> datetime:
    """Instante atual em UTC. Timestamps do pacote são sempre timezone-aware."""
    return datetime.now(timezone.utc)


def _num(value: float) -> Any:
    """Preserva inteiros (contagem de nós) e arredonda floats (GB/TB)."""
    if isinstance(value, bool):
        return value
    if isinstance(value, int):
        return value
    f = float(value)
    return int(f) if f.is_integer() else round(f, 2)


class Layer(str, Enum):
    INGEST = "ingest"      # ingestão (recepção, fila, normalização)
    INDEX = "index"        # processamento / indexação
    SEARCH = "search"      # busca e painéis
    HOT = "hot"            # armazenamento quente
    COLD = "cold"          # armazenamento frio
    FROZEN = "frozen"      # arquivo congelado


SCALABLE_NODE_LAYERS: Tuple[Layer, ...] = (Layer.INGEST, Layer.INDEX, Layer.SEARCH)
SCALABLE_LAYERS: Tuple[Layer, ...] = SCALABLE_NODE_LAYERS + (Layer.HOT,)


class Action(str, Enum):
    SCALE_UP = "scale_up"
    SCALE_DOWN = "scale_down"
    HOLD = "hold"                    # sinal presente, aguardando janela/cooldown/aprovação
    NOOP = "noop"                    # métricas dentro da histerese, modo manual, etc.
    BLOCKED_COST = "blocked_cost"    # guardrail de FinOps: exige aprovação humana
    BLOCKED_LIMIT = "blocked_limit"  # limite mínimo/máximo da camada atingido


@dataclass(frozen=True)
class NodeSpec:
    """Nó de uma camada: shape (vCPU, RAM) e quantidade."""
    vcpu: int
    ram_gb: int
    count: int = 1

    def with_count(self, count: int) -> "NodeSpec":
        return NodeSpec(self.vcpu, self.ram_gb, max(0, int(count)))

    @property
    def vcpu_total(self) -> int:
        return self.vcpu * self.count

    @property
    def ram_gb_total(self) -> int:
        return self.ram_gb * self.count

    def to_dict(self) -> Dict[str, Any]:
        return {"vcpu": self.vcpu, "ram_gb": self.ram_gb, "count": self.count,
                "vcpu_total": self.vcpu_total, "ram_gb_total": self.ram_gb_total}


@dataclass(frozen=True)
class StorageSpec:
    """Armazenamento por tier (em GB)."""
    hot_gb: float
    cold_gb: float
    frozen_gb: float
    hot_retention_days: int = 7
    cold_retention_days: int = 30

    def with_hot_gb(self, gb: float) -> "StorageSpec":
        return replace(self, hot_gb=max(0.0, float(gb)))

    @property
    def hot_tb(self) -> float:
        return self.hot_gb / 1024.0

    @property
    def cold_tb(self) -> float:
        return self.cold_gb / 1024.0

    @property
    def frozen_tb(self) -> float:
        return self.frozen_gb / 1024.0

    def to_dict(self) -> Dict[str, Any]:
        return {"hot_tb": round(self.hot_tb, 2), "cold_tb": round(self.cold_tb, 2),
                "frozen_tb": round(self.frozen_tb, 2),
                "hot_retention_days": self.hot_retention_days,
                "cold_retention_days": self.cold_retention_days}


@dataclass(frozen=True)
class ResourceProfile:
    """Perfil de infraestrutura imutável (troca por replace com with_value)."""
    slug: str
    name: str
    tier: int
    description: str
    use_case: str
    ingest: NodeSpec
    index: NodeSpec
    search: NodeSpec
    storage: StorageSpec
    scale_to_zero_allowed: bool = False

    def with_layer_count(self, layer_name: str, count: int) -> "ResourceProfile":
        spec = getattr(self, layer_name)
        return replace(self, **{layer_name: spec.with_count(count)})

    def with_hot_gb(self, gb: float) -> "ResourceProfile":
        return replace(self, storage=self.storage.with_hot_gb(gb))

    def with_value(self, layer_name: str, value: float) -> "ResourceProfile":
        """Altera o valor de uma camada escalável (nós ou GB hot)."""
        if layer_name == Layer.HOT.value:
            return self.with_hot_gb(value)
        spec = getattr(self, layer_name)
        return replace(self, **{layer_name: spec.with_count(int(round(float(value))))})


@dataclass
class MetricSample:
    """Amostra de métricas observadas em um instante."""
    timestamp: datetime
    eps: float
    queue_depth: float = 0.0
    ingest_latency_ms: float = 0.0
    cpu_pct: float = 0.0
    memory_pct: float = 0.0
    hot_disk_pct: float = 0.0
    source: str = "synthetic"

    def to_dict(self) -> Dict[str, Any]:
        return {"timestamp": self.timestamp.isoformat(), "eps": round(self.eps, 1),
                "queue_depth": round(self.queue_depth, 1),
                "ingest_latency_ms": round(self.ingest_latency_ms, 1),
                "cpu_pct": round(self.cpu_pct, 1), "memory_pct": round(self.memory_pct, 1),
                "hot_disk_pct": round(self.hot_disk_pct, 1), "source": self.source}


@dataclass
class Reason:
    """Motivo (qual métrica disparou) de uma decisão."""
    metric: str
    value: float
    threshold: float
    detail: str = ""

    def text(self) -> str:
        base = f"{self.metric}={round(self.value, 2):g} (limite {self.threshold:g})"
        return f"{base} — {self.detail}" if self.detail else base

    def to_dict(self) -> Dict[str, Any]:
        return {"metric": self.metric, "value": round(self.value, 2),
                "threshold": self.threshold, "detail": self.detail}


@dataclass
class Change:
    """Alteração proposta/aplicada em uma camada."""
    layer: str
    from_value: float
    to_value: float
    direction: str = "up"
    blocked: bool = False
    detail: str = ""
    reasons: List[Reason] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {"layer": self.layer, "from": _num(self.from_value), "to": _num(self.to_value),
                "direction": self.direction, "blocked": self.blocked, "detail": self.detail,
                "reasons": [r.to_dict() for r in self.reasons]}


@dataclass
class Decision:
    """Decisão do motor de auto scaling (sempre auditada)."""
    timestamp: datetime
    action: Action
    decision_id: str = ""
    changes: List[Change] = field(default_factory=list)
    reasons: List[Reason] = field(default_factory=list)
    note: str = ""
    approval_required: bool = False
    approved: Optional[bool] = None
    approved_by: str = ""
    applied: bool = False
    dry_run: bool = True
    cost_before: float = 0.0
    cost_after: float = 0.0
    cost_cap: float = 0.0
    currency: str = "USD"
    pending_decision_id: Optional[str] = None
    signature: Optional[Tuple[Tuple[str, float], ...]] = field(default=None, repr=False)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "decision_id": self.decision_id,
            "timestamp": self.timestamp.isoformat(),
            "action": self.action.value,
            "changes": [c.to_dict() for c in self.changes],
            "reasons": [r.to_dict() for r in self.reasons],
            "note": self.note,
            "approval_required": self.approval_required,
            "approved": self.approved,
            "approved_by": self.approved_by,
            "applied": self.applied,
            "dry_run": self.dry_run,
            "cost": {"before": self.cost_before, "after": self.cost_after,
                     "cap": self.cost_cap, "currency": self.currency},
            "pending_decision_id": self.pending_decision_id,
        }