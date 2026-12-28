"""ORI CLOUD SCALING — dimensionamento de infraestrutura em nuvem do ORI SIEM.

Pacote Python 100% stdlib. Nenhuma dependência externa, nenhum nome de
fabricante: os recursos são unidades abstratas (vCPU, GB de RAM, GB de disco).
"""
from __future__ import annotations

from .audit import AuditEvent, AuditLog
from .capacity import CapacityReport, capacity_report
from .cost import CostBreakdown, CostModel, monthly_cost, node_cost
from .engine import AutoScaler
from .models import (Action, Change, Decision, Layer, MetricSample, NodeSpec,
                     Reason, ResourceProfile, StorageSpec, SCALABLE_LAYERS,
                     SCALABLE_NODE_LAYERS, utcnow)
from .policy import (MODES, LayerLimit, ScalingPolicy, default_limits,
                     default_policy)
from .profiles import (PROFILE_ORDER, PROFILES, get_profile, profile_summary,
                       profile_table)
from .simulator import SCENARIOS, SimulationResult, run_simulation

__version__ = "1.0.0"
__all__ = [
    "__version__", "Action", "Change", "Decision", "Layer", "MetricSample",
    "NodeSpec", "Reason", "ResourceProfile", "StorageSpec", "SCALABLE_LAYERS",
    "SCALABLE_NODE_LAYERS", "utcnow", "CapacityReport", "capacity_report",
    "CostBreakdown", "CostModel", "monthly_cost", "node_cost", "AutoScaler",
    "MODES", "LayerLimit", "ScalingPolicy", "default_limits", "default_policy",
    "PROFILE_ORDER", "PROFILES", "get_profile", "profile_summary",
    "profile_table", "SCENARIOS", "SimulationResult", "run_simulation",
    "AuditEvent", "AuditLog",
]