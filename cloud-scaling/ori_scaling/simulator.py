"""Simulador: dada uma série sintética de EPS/fila, mostra as decisões do motor."""
from __future__ import annotations

import math
import random
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional

from .capacity import capacity_report
from .engine import AutoScaler
from .models import Action, Change, Decision, MetricSample, ResourceProfile
from .policy import ScalingPolicy, default_policy
from .profiles import get_profile, profile_summary

DEFAULT_STEP_MINUTES = 5
DEFAULT_START = datetime(2026, 1, 1, tzinfo=timezone.utc)

SCENARIOS: Dict[str, str] = {
    "dia-normal": "curva senoidal de expediente (24h)",
    "pico": "carga baixa, pico sustentado acima da capacidade e retorno",
    "vale": "carga alta seguida de vale prolongado (testa scale-down)",
    "oscilante": "alternância rápida acima/abaixo do limiar (testa histerese)",
}


def scenario_eps_factors(scenario: str, steps: int) -> List[float]:
    """Fatores de carga (relativos à capacidade inicial) por passo da simulação."""
    if scenario not in SCENARIOS:
        raise ValueError(f"cenário desconhecido: {scenario!r}. Opções: {', '.join(SCENARIOS)}")
    factors: List[float] = []
    for i in range(steps):
        hours = (i * DEFAULT_STEP_MINUTES) / 60.0
        if scenario == "pico":
            f = 0.25 if i < max(3, steps // 5) else (1.05 if i < int(steps * 0.75) else 0.30)
        elif scenario == "vale":
            f = 0.85 if i < max(3, steps // 3) else 0.10
        elif scenario == "dia-normal":
            f = (0.30 + 0.55 * math.sin(math.pi * (hours - 6.0) / 12.0)
                 if 6.0 <= hours <= 18.0 else 0.20)
        else:  # oscilante
            f = 1.05 if i % 2 == 0 else 0.50
        factors.append(f)
    return factors


def derive_metrics(eps: float, profile: ResourceProfile, elapsed_hours: float) -> Dict[str, float]:
    """Heurísticas de métricas derivadas a partir do EPS e do perfil ativo.

    O simulador é um laço fechado: as métricas reagem à capacidade corrente,
    então escalar para cima alivia CPU/fila e escalar para baixo volta a
    apertar — é o que permite observar (e validar) a histerese.
    """
    cap = capacity_report(profile)
    util = (eps / cap.eps_max) if cap.eps_max > 0 else 0.0
    cpu = max(1.0, min(99.0, 5.0 + util * 95.0))
    memory = max(5.0, min(99.0, 15.0 + util * 80.0))
    queue = 0.0 if util < 0.85 else (util - 0.85) * cap.eps_max * 8.0
    latency = 50.0 + max(0.0, util - 0.5) * 3500.0
    disk = max(5.0, min(99.0, 22.0 + util * 40.0 + elapsed_hours * 1.2))
    return {"queue_depth": round(queue, 1), "ingest_latency_ms": round(latency, 1),
            "cpu_pct": round(cpu, 1), "memory_pct": round(memory, 1),
            "hot_disk_pct": round(disk, 1)}


@dataclass
class SimulationResult:
    scenario: str
    profile_slug: str
    steps: int
    step_minutes: int
    dry_run: bool
    currency: str
    timeline: List[Dict[str, Any]]
    counts: Dict[str, int]
    applied_changes: int
    direction_flips: int
    cost_start: float
    cost_end: float
    cost_peak: float
    cost_cap: float
    final_profile: Dict[str, Any]
    projected_profile: Dict[str, Any]
    pending_decisions: List[Dict[str, Any]] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "scenario": self.scenario, "profile": self.profile_slug, "steps": self.steps,
            "step_minutes": self.step_minutes, "dry_run": self.dry_run,
            "currency": self.currency, "counts": self.counts,
            "applied_changes": self.applied_changes, "direction_flips": self.direction_flips,
            "cost": {"start": round(self.cost_start, 2), "end": round(self.cost_end, 2),
                     "peak": round(self.cost_peak, 2), "cap": self.cost_cap},
            "final_profile": self.final_profile, "projected_profile": self.projected_profile,
            "pending_decisions": self.pending_decisions, "timeline": self.timeline,
        }

    def summary_lines(self, only_actions: bool = True) -> List[str]:
        lines = [f"cenário={self.scenario} perfil={self.profile_slug} passos={self.steps} "
                 f"(passo={self.step_minutes}min) dry_run={self.dry_run} moeda={self.currency}"]
        for row in self.timeline:
            if only_actions and row["action"] == "noop":
                continue
            changes = "; ".join(f"{c['layer']} {c['from']}->{c['to']}" for c in row["changes"])
            flag = ("aplicado" if row["applied"]
                    else ("aguarda aprovação" if row["approval_required"] else "proposta"))
            lines.append(
                f"{row['t']} eps={row['eps']:.0f} fila={row['queue_depth']:.0f} "
                f"cpu={row['cpu_pct']:.0f}% disco_hot={row['hot_disk_pct']:.0f}% "
                f"acao={row['action']} {changes} custo={row['cost_after']:.2f} [{flag}]")
        lines.append(f"decisões por ação: {self.counts}")
        lines.append(f"custo real {self.cost_start:.2f} -> {self.cost_end:.2f} "
                     f"(pico real {self.cost_peak:.2f}, teto {self.cost_cap:.2f})")
        lines.append(f"mudanças aplicadas={self.applied_changes} "
                     f"trocas_de_direção={self.direction_flips} "
                     f"pendentes={len(self.pending_decisions)}")
        return lines


def _count_direction_flips(changes: List[Change]) -> int:
    flips, last = 0, None
    for change in changes:
        if change.direction != last:
            if last is not None:
                flips += 1
            last = change.direction
    return flips


def run_simulation(scenario: str = "pico", profile: str = "medio", steps: int = 60,
                   step_minutes: int = DEFAULT_STEP_MINUTES,
                   policy: Optional[ScalingPolicy] = None, dry_run: bool = True,
                   seed: int = 7, start: Optional[datetime] = None,
                   noise: float = 0.01) -> SimulationResult:
    """Executa a série sintética e devolve linha do tempo + decisões."""
    base = get_profile(profile)
    if policy is None:
        policy = default_policy(base, mode="auto", dry_run=dry_run)
    scaler = AutoScaler(base, policy=policy)
    cap0 = capacity_report(base).eps_max
    rng = random.Random(seed)
    start = start or DEFAULT_START

    cost_start = scaler.cost(scaler.profile).total
    cost_peak = cost_start
    timeline: List[Dict[str, Any]] = []

    for i, factor in enumerate(scenario_eps_factors(scenario, steps)):
        ts = start + timedelta(minutes=step_minutes * i)
        eps = max(0.0, cap0 * factor * (1.0 + rng.uniform(-noise, noise)))
        metrics = derive_metrics(eps, scaler.active, elapsed_hours=i * step_minutes / 60.0)
        sample = MetricSample(timestamp=ts, eps=round(eps, 1),
                              source=f"synthetic:{scenario}", **metrics)
        decision = scaler.evaluate(sample)
        actual_cost = scaler.cost(scaler.profile).total
        cost_peak = max(cost_peak, actual_cost)
        timeline.append({
            "t": ts.isoformat(), "eps": sample.eps,
            "queue_depth": sample.queue_depth, "cpu_pct": sample.cpu_pct,
            "memory_pct": sample.memory_pct, "hot_disk_pct": sample.hot_disk_pct,
            "action": decision.action.value,
            "changes": [c.to_dict() for c in decision.changes],
            "applied": decision.applied,
            "approval_required": decision.approval_required,
            "cost_before": decision.cost_before, "cost_after": decision.cost_after,
            "decision_id": decision.decision_id,
            "pending_decision_id": decision.pending_decision_id,
        })

    counts: Dict[str, int] = {}
    for decision in scaler.history:
        counts[decision.action.value] = counts.get(decision.action.value, 0) + 1
    applied = [c for d in scaler.history if d.applied for c in d.changes if not c.blocked]

    return SimulationResult(
        scenario=scenario, profile_slug=base.slug, steps=steps, step_minutes=step_minutes,
        dry_run=policy.dry_run, currency=scaler.cost_model.currency, timeline=timeline,
        counts=counts, applied_changes=len(applied),
        direction_flips=_count_direction_flips(applied),
        cost_start=cost_start, cost_end=scaler.cost(scaler.profile).total,
        cost_peak=cost_peak, cost_cap=policy.cost_cap_month,
        final_profile=profile_summary(scaler.profile),
        projected_profile=profile_summary(scaler.active),
        pending_decisions=[d.to_dict() for d in scaler.pending.values()],
    )