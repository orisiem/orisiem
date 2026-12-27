"""ORI SIEM — motor de risco de entidades (implementação original).

Conceito público de referência: score de risco de host/usuário/serviço 0-100,
recalculado periodicamente, alimentado por alertas, criticidade de ativo e
watchlists (SIEMs e XDRs de mercado).

Implementação própria do ORI: decaimento exponencial por meia-vida, saturação
assintótica, amortecimento de rajada por regra, peso por tática MITRE, peso por
criticidade do ativo, propagação de risco por vínculo e explicação por sinal.

Determinismo: sinais ativos são ordenados por (ts, signal_id) antes de qualquer
soma de ponto flutuante; contribuições e propagação têm desempate determinístico;
avaliações terminam ordenadas por (-score, entity.key).
"""
from __future__ import annotations

import math
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Iterable, Optional

from .models import CRITICALITY_WEIGHT, Entity, EntityRef, Signal, iso, parse_ts

TACTIC_WEIGHT = {
    "reconnaissance": 0.70,
    "initial-access": 1.00,
    "execution": 1.10,
    "persistence": 1.20,
    "privilege-escalation": 1.30,
    "defense-evasion": 1.10,
    "credential-access": 1.40,
    "discovery": 0.80,
    "lateral-movement": 1.30,
    "collection": 1.10,
    "command-and-control": 1.30,
    "exfiltration": 1.50,
    "impact": 1.60,
}
DEFAULT_TACTIC_WEIGHT = 1.00
MAX_SCORE = 100.0
BANDS = (("low", 0.0), ("medium", 20.0), ("high", 45.0), ("critical", 70.0))


@dataclass(frozen=True)
class RiskConfig:
    window_hours: float = 72.0
    half_life_hours: float = 18.0
    saturation_scale: float = 2.0
    burst_window_minutes: float = 30.0
    burst_max_multiplier: float = 2.5
    propagation_factor: float = 0.35
    propagation_hops: int = 1


def band_for(score: float) -> str:
    label = BANDS[0][0]
    for name, threshold in BANDS:
        if score >= threshold:
            label = name
    return label


def _signal_order(signal: Signal) -> tuple:
    """Chave de ordenação determinística de sinais."""
    return (signal.ts, signal.signal_id, signal.rule_id)


@dataclass
class Contribution:
    signal_id: str
    rule_id: str
    ts: datetime
    base: float
    decay: float
    effective: float
    reason: str

    def sort_key(self) -> tuple:
        return (-self.effective, self.ts, self.signal_id, self.rule_id)

    def to_dict(self) -> dict:
        return {
            "signal_id": self.signal_id,
            "rule_id": self.rule_id,
            "ts": iso(self.ts),
            "base": round(self.base, 4),
            "decay": round(self.decay, 4),
            "effective": round(self.effective, 4),
            "reason": self.reason,
        }


@dataclass
class RiskAssessment:
    entity: EntityRef
    score: float
    band: str
    own_raw: float
    propagated_raw: float
    signal_count: int
    first_seen: Optional[datetime]
    last_seen: Optional[datetime]
    contributions: list[Contribution] = field(default_factory=list)
    propagated_from: list[tuple[str, float]] = field(default_factory=list)

    @property
    def total_raw(self) -> float:
        return self.own_raw + self.propagated_raw

    def to_dict(self) -> dict:
        return {
            "entity": self.entity.key,
            "entity_type": self.entity.entity_type,
            "score": round(self.score, 2),
            "band": self.band,
            "own_raw": round(self.own_raw, 4),
            "propagated_raw": round(self.propagated_raw, 4),
            "signal_count": self.signal_count,
            "first_seen": iso(self.first_seen) if self.first_seen else None,
            "last_seen": iso(self.last_seen) if self.last_seen else None,
            "propagated_from": [{"entity": k, "raw": round(v, 4)} for k, v in self.propagated_from],
            "contributions": [c.to_dict() for c in self.contributions],
        }


class RiskEngine:
    """Score 0-100 explicável por entidade.

    Fórmula:
      base(s)      = peso * peso_severidade * confiança * amortecimento_rajada
      contrib(s,e) = base(s) * decaimento(idade) * peso_tática * peso_criticidade
      raw(e)       = soma das contribuições próprias + propagação por vínculo
      score(e)     = 100 * (1 - exp(-raw / saturation_scale))
    """

    def __init__(self, config: Optional[RiskConfig] = None, entities: Optional[dict[str, Entity]] = None,
                 relations: Optional[dict[str, list[tuple[str, float]]]] = None):
        self.config = config or RiskConfig()
        self.entities = entities or {}
        self.relations = {
            k: sorted(((str(p), float(f)) for p, f in v), key=lambda item: (item[0], item[1]))
            for k, v in (relations or {}).items()
        }
        # Supressão só é aplicada após aprovação humana registrada pelo analista.
        self.suppressed_rules: set[str] = set()
        self.excluded_signals: set[str] = set()

    def suppress_rule(self, rule_id: str, approved_by: str) -> None:
        if not approved_by:
            raise ValueError("supressão exige aprovador humano identificado")
        self.suppressed_rules.add(rule_id)

    def exclude_signal(self, signal_id: str, approved_by: str) -> None:
        if not approved_by:
            raise ValueError("exclusão exige aprovador humano identificado")
        self.excluded_signals.add(signal_id)

    def _decay(self, age_hours: float) -> float:
        if age_hours <= 0.0:
            return 1.0
        return 0.5 ** (age_hours / self.config.half_life_hours)

    def _criticality_multiplier(self, ref: EntityRef) -> float:
        entity = self.entities.get(ref.key)
        criticality = entity.criticality if entity else "standard"
        return CRITICALITY_WEIGHT.get(criticality, 1.0)

    def _burst_multipliers(self, signals: list[Signal]) -> dict[str, float]:
        groups: dict[str, list[Signal]] = {}
        for signal in signals:
            groups.setdefault(signal.rule_id or signal.signal_id, []).append(signal)
        window = timedelta(minutes=self.config.burst_window_minutes)
        multipliers: dict[str, float] = {}
        for key in sorted(groups):
            group = sorted(groups[key], key=_signal_order)
            clusters = [[group[0]]]
            for signal in group[1:]:
                if signal.ts - clusters[-1][-1].ts <= window:
                    clusters[-1].append(signal)
                else:
                    clusters.append([signal])
            for cluster in clusters:
                n = len(cluster)
                factor = 1.0 if n == 1 else min(self.config.burst_max_multiplier, 1.0 + math.log(n)) / n
                for signal in cluster:
                    multipliers[signal.signal_id] = factor
        return multipliers

    def _active(self, signals: Iterable[Signal], now: datetime) -> list[Signal]:
        start = now - timedelta(hours=self.config.window_hours)
        out: list[Signal] = []
        for signal in signals:
            if signal.signal_id in self.excluded_signals:
                continue
            if signal.rule_id and signal.rule_id in self.suppressed_rules:
                continue
            if signal.ts < start:
                continue
            out.append(signal)
        out.sort(key=_signal_order)
        return out

    def assess(self, signals: Iterable[Signal], now, entity_keys: Optional[Iterable[str]] = None) -> list[RiskAssessment]:
        now_dt = parse_ts(now)
        active = self._active(list(signals), now_dt)
        multipliers = self._burst_multipliers(active)

        own: dict[str, float] = {}
        contribs: dict[str, list[Contribution]] = {}
        refs: dict[str, EntityRef] = {}
        first: dict[str, datetime] = {}
        last: dict[str, datetime] = {}
        count: dict[str, int] = {}

        for signal in active:
            age_hours = (now_dt - signal.ts).total_seconds() / 3600.0
            decay = self._decay(age_hours)
            tactic_mult = TACTIC_WEIGHT.get(signal.mitre_tactic, DEFAULT_TACTIC_WEIGHT)
            base = (
                signal.weight
                * signal.severity_weight
                * max(0.0, min(1.0, signal.confidence))
                * multipliers.get(signal.signal_id, 1.0)
            )
            for ref in sorted(signal.entities, key=lambda r: r.key):
                effective = base * decay * tactic_mult * self._criticality_multiplier(ref)
                refs[ref.key] = ref
                own[ref.key] = own.get(ref.key, 0.0) + effective
                contribs.setdefault(ref.key, []).append(
                    Contribution(
                        signal.signal_id, signal.rule_id, signal.ts, base, decay, effective,
                        f"severidade={signal.severity}; tática={signal.mitre_tactic or 'n/d'}; confiança={signal.confidence:.2f}",
                    )
                )
                first[ref.key] = min(first.get(ref.key, signal.ts), signal.ts)
                last[ref.key] = max(last.get(ref.key, signal.ts), signal.ts)
                count[ref.key] = count.get(ref.key, 0) + 1

        propagated, sources = self._propagate(own)

        keys = set(own) | set(propagated)
        if entity_keys is not None:
            keys &= {str(k) for k in entity_keys}

        assessments: list[RiskAssessment] = []
        for key in sorted(keys):
            ref = refs.get(key) or self._ref_from_key(key)
            own_raw = own.get(key, 0.0)
            prop_raw = propagated.get(key, 0.0)
            total = own_raw + prop_raw
            score = MAX_SCORE * (1.0 - math.exp(-total / self.config.saturation_scale)) if total > 0 else 0.0
            assessments.append(
                RiskAssessment(
                    entity=ref,
                    score=score,
                    band=band_for(score),
                    own_raw=own_raw,
                    propagated_raw=prop_raw,
                    signal_count=count.get(key, 0),
                    first_seen=first.get(key),
                    last_seen=last.get(key),
                    contributions=sorted(contribs.get(key, []), key=Contribution.sort_key),
                    propagated_from=sorted(sources.get(key, []), key=lambda p: (-p[1], p[0])),
                )
            )
        assessments.sort(key=lambda a: (-round(a.score, 12), a.entity.key))
        return assessments

    def assess_entity(self, entity_key: str, signals: Iterable[Signal], now) -> Optional[RiskAssessment]:
        results = self.assess(signals, now, entity_keys=[entity_key])
        return results[0] if results else None

    @staticmethod
    def _ref_from_key(key: str) -> EntityRef:
        entity_type, _, entity_id = key.partition(":")
        return EntityRef(entity_type, entity_id)

    def _propagate(self, own: dict[str, float]) -> tuple[dict[str, float], dict[str, list[tuple[str, float]]]]:
        propagated: dict[str, float] = {}
        sources: dict[str, list[tuple[str, float]]] = {}
        current = dict(own)
        for _ in range(max(0, self.config.propagation_hops)):
            nxt: dict[str, float] = {}
            for key in sorted(current):
                value = current[key]
                for neighbor, factor in self.relations.get(key, []):
                    add = value * factor * self.config.propagation_factor
                    propagated[neighbor] = propagated.get(neighbor, 0.0) + add
                    sources.setdefault(neighbor, []).append((key, add))
                    nxt[neighbor] = nxt.get(neighbor, 0.0) + add
            current = nxt
            if not current:
                break
        return propagated, sources