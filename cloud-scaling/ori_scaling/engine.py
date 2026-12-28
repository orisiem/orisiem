"""Motor de AUTO SCALING por regras do ORI CLOUD SCALING.

Regras:
  * Subida: pressão de ingestão (fila/latência), EPS acima de eps_up_ratio da
    capacidade nas camadas que formam o gargalo, CPU/memória altos no gargalo,
    disco hot acima de disk_up_pct.
  * Descida: todas as condições de folga (EPS, fila, latência, CPU, memória e,
    para o hot, disco) simultaneamente satisfeitas.
  * Histerese: limiares de subida e descida separados.
  * Janela de estabilização: o sinal precisa persistir stabilization_seconds.
  * Cooldown: após qualquer ação, a camada fica em silêncio por cooldown_seconds.
  * Limites: mínimo/máximo por camada (LayerLimit).
  * Guardrail de FinOps: escalar acima do teto de custo exige aprovação humana.
  * Modo seguro: dry_run por padrão — gera plano/recomendação sem tocar a infra.
  * Auditoria: toda decisão é registrada com o motivo (métrica que disparou).
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from typing import Any, Dict, List, Optional, Sequence, Tuple

from .audit import AuditLog
from .capacity import CapacityReport, capacity_report
from .cost import CostBreakdown, CostModel, monthly_cost
from .models import (Action, Change, Decision, Layer, MetricSample, Reason,
                     ResourceProfile, SCALABLE_LAYERS, utcnow)
from .policy import ScalingPolicy, default_limits, default_policy
from .profiles import get_profile

Proposal = Tuple[str, float, float, str, List[Reason], float]


@dataclass
class _LayerState:
    breach_direction: Optional[str] = None
    breach_since: Optional[datetime] = None
    last_action_at: Optional[datetime] = None


def _flatten(changes: Sequence[Change]) -> List[Reason]:
    seen: set = set()
    out: List[Reason] = []
    for change in changes:
        for reason in change.reasons:
            key = (reason.metric, reason.threshold)
            if key in seen:
                continue
            seen.add(key)
            out.append(reason)
    return out


class AutoScaler:
    """Motor de auto scaling com estado (histerese temporal + pendências de aprovação)."""

    def __init__(self, profile: ResourceProfile, policy: Optional[ScalingPolicy] = None,
                 cost_model: Optional[CostModel] = None, audit: Optional[AuditLog] = None):
        self.base_profile = profile
        self.profile = profile
        self._projection = profile      # plano simulado usado em DRY-RUN
        self.policy = policy if policy is not None else default_policy(profile)
        self.cost_model = cost_model if cost_model is not None else CostModel()
        self.audit = audit if audit is not None else AuditLog()
        self._state: Dict[str, _LayerState] = {l.value: _LayerState() for l in SCALABLE_LAYERS}
        self.pending: Dict[str, Decision] = {}
        self.history: List[Decision] = []
        self._seq = 0

    # ------------------------------------------------------------------ estado
    @property
    def active(self) -> ResourceProfile:
        """Perfil usado nos cálculos: o real, ou o plano simulado em DRY-RUN."""
        return self._projection if self.policy.dry_run else self.profile

    def cost(self, profile: Optional[ResourceProfile] = None) -> CostBreakdown:
        return monthly_cost(profile or self.active, self.cost_model,
                            self.policy.idle_stop_hours_per_day)

    def layer_value(self, layer: Layer) -> float:
        if layer is Layer.HOT:
            return float(self.active.storage.hot_gb)
        return float(getattr(self.active, layer.value).count)

    def snapshot(self) -> Dict[str, Any]:
        cap = capacity_report(self.active)
        cost = self.cost()
        real = monthly_cost(self.profile, self.cost_model, self.policy.idle_stop_hours_per_day)
        layers: Dict[str, Dict[str, float]] = {}
        for layer in SCALABLE_LAYERS:
            lim = self.policy.limits[layer.value]
            layers[layer.value] = {"value": _num(self.layer_value(layer)),
                                   "min": _num(lim.minimum),
                                   "max": _num(lim.maximum), "step": _num(lim.step)}
        return {
            "profile": self.active.slug, "profile_name": self.active.name,
            "mode": self.policy.mode, "dry_run": self.policy.dry_run,
            "currency": cost.currency,
            "monthly_cost": round(cost.total, 2),
            "monthly_cost_real": round(real.total, 2),
            "cost_cap_month": self.policy.cost_cap_month,
            "cost_usage_pct": round(cost.total / self.policy.cost_cap_month * 100.0, 1)
                              if self.policy.cost_cap_month else None,
            "capacity_eps": round(cap.eps_max, 1),
            "capacity_gb_per_day": round(cap.gb_per_day, 2),
            "eps_bottleneck": cap.eps_bottleneck,
            "layers": layers,
            "pending": [d.decision_id for d in self.pending.values()],
        }

    # ------------------------------------------------------------------ ajustes
    def set_mode(self, mode: str, dry_run: Optional[bool] = None, actor: str = "operador") -> None:
        """Troca manual/automático. Reinicia janelas e descarta plano simulado/pendências."""
        self.policy = replace_policy(self.policy, mode=mode,
                                     dry_run=self.policy.dry_run if dry_run is None else bool(dry_run))
        self._state = {l.value: _LayerState() for l in SCALABLE_LAYERS}
        self._projection = self.profile
        self.pending.clear()
        self.audit.record_manual(self.profile.slug, self.policy.mode, actor,
                                 note=f"dry_run={self.policy.dry_run}")

    def update_policy(self, actor: str = "operador", **changes: Any) -> ScalingPolicy:
        """Atualiza campos da política (ex.: cost_cap_month, limites, limiares)."""
        self.policy = replace_policy(self.policy, **changes)
        self.audit.record_manual(self.profile.slug, self.policy.mode, actor,
                                 note=f"política atualizada: {sorted(changes)}")
        return self.policy

    def manual_select_profile(self, slug: str, actor: str = "operador") -> ResourceProfile:
        """Seleção manual de perfil (redimensiona o catálogo inteiro)."""
        profile = get_profile(slug)
        self.profile = profile
        self._projection = profile
        self.base_profile = profile
        self.policy = replace_policy(self.policy, limits=default_limits(profile))
        self._state = {l.value: _LayerState() for l in SCALABLE_LAYERS}
        self.pending.clear()
        self.audit.record_manual(profile.slug, self.policy.mode, actor,
                                 note="seleção manual de perfil")
        return profile

    # ------------------------------------------------------------------ avaliação
    def evaluate(self, sample: MetricSample) -> Decision:
        now = sample.timestamp
        if now.tzinfo is None:
            raise ValueError("MetricSample.timestamp deve ser timezone-aware (UTC)")

        cap = capacity_report(self.active)
        base_cost = self.cost().total
        decision = Decision(timestamp=now, action=Action.NOOP,
                            decision_id=self._next_id(now),
                            dry_run=self.policy.dry_run,
                            cost_before=round(base_cost, 2), cost_after=round(base_cost, 2),
                            cost_cap=self.policy.cost_cap_month,
                            currency=self.cost_model.currency)

        if self.policy.mode != "auto":
            decision.note = "modo manual: o motor não altera a infraestrutura"
            self._record(decision)
            return decision

        signals = self._signals(sample, cap)
        proposed: List[Proposal] = []
        limit_changes: List[Change] = []
        stabilizing = False
        holding = False

        for layer in SCALABLE_LAYERS:
            name = layer.value
            ups, downs = signals[name]
            st = self._state[name]
            if bool(ups) == bool(downs):
                st.breach_direction = None
                st.breach_since = None
                continue
            direction = "up" if ups else "down"
            reasons = ups if ups else downs
            if st.breach_direction != direction or st.breach_since is None:
                st.breach_direction = direction
                st.breach_since = now
                stabilizing = True
                continue
            if (now - st.breach_since).total_seconds() < self.policy.stabilization_seconds:
                stabilizing = True
                continue
            if (st.last_action_at is not None
                    and (now - st.last_action_at).total_seconds() < self.policy.cooldown_seconds):
                holding = True
                continue

            current = self.layer_value(layer)
            limit = self.policy.limits[name]
            step = abs(limit.step) if limit.step else 1.0
            if direction == "up":
                target = min(current + step, limit.maximum)
                if target <= current + 1e-9:
                    limit_changes.append(Change(
                        layer=name, from_value=current, to_value=current, direction="up",
                        blocked=True, reasons=list(reasons),
                        detail=f"limite máximo da camada {name} atingido ({_num(limit.maximum)})"))
                    continue
            else:
                target = max(current - step, limit.minimum)
                if target >= current - 1e-9:
                    continue
            proposed.append((name, current, target, direction, list(reasons),
                             self._slack(name, sample, cap)))

        up_proposed = [p for p in proposed if p[3] == "up"]
        down_proposed = [p for p in proposed if p[3] == "down"]

        # (1) guardrail de FinOps: subida que fura o teto exige aprovação humana
        if up_proposed:
            after = self.active
            for name, _cur, target, _d, _rs, _sl in up_proposed:
                after = after.with_value(name, target)
            projected_cost = self.cost(after).total
            if projected_cost > self.policy.cost_cap_month + 1e-6:
                changes = [Change(
                    layer=n, from_value=c, to_value=t, direction="up", blocked=True, reasons=rs,
                    detail=(f"custo projetado {projected_cost:.2f} acima do teto de "
                            f"{self.policy.cost_cap_month:.2f} {self.cost_model.currency}"))
                    for n, c, t, _d, rs, _s in up_proposed]
                signature = tuple((c.layer, c.to_value) for c in changes)
                decision.changes = changes
                decision.reasons = _flatten(changes)
                decision.cost_after = round(projected_cost, 2)
                existing = self._pending_for(signature)
                if existing is not None:
                    decision.action = Action.HOLD
                    decision.pending_decision_id = existing.decision_id
                    decision.approval_required = True
                    decision.note = (f"aguardando aprovação humana: decisão {existing.decision_id} "
                                     "bloqueada pelo teto de custo")
                else:
                    decision.action = Action.BLOCKED_COST
                    decision.approval_required = True
                    decision.signature = signature
                    self.pending[decision.decision_id] = decision
                    decision.note = ("guardrail de FinOps: escalar além do teto exige aprovação "
                                     f"humana ({projected_cost:.2f} > {self.policy.cost_cap_month:.2f})")
                for change in changes:
                    self._reset_after_action(change.layer, now)
                self._record(decision)
                return decision

        # (2) pressão manda: subidas descartam descidas no mesmo ciclo
        if up_proposed:
            chosen = up_proposed
        else:
            chosen = sorted(down_proposed, key=lambda item: item[5], reverse=True)[:1]

        changes: List[Change] = [
            Change(layer=n, from_value=c, to_value=t, direction=d, reasons=rs,
                   detail="; ".join(r.text() for r in rs))
            for n, c, t, d, rs, _slack in chosen]

        if changes:
            projected = self.active
            for change in changes:
                projected = projected.with_value(change.layer, change.to_value)
            decision.changes = changes
            decision.reasons = _flatten(changes)
            decision.cost_after = round(self.cost(projected).total, 2)
            decision.signature = tuple((c.layer, c.to_value) for c in changes)
            is_down = any(c.direction == "down" for c in changes)
            decision.action = Action.SCALE_DOWN if is_down else Action.SCALE_UP
            needs_approval = is_down and self.policy.approval_for_scale_down

            if self.policy.dry_run:
                for change in changes:
                    self._projection = self._projection.with_value(change.layer, change.to_value)
                    self._reset_after_action(change.layer, now)
                decision.approval_required = needs_approval
                if needs_approval:
                    self.pending[decision.decision_id] = decision
                decision.note = ("proposta em DRY-RUN: plano simulado, infraestrutura real não "
                                 "alterada" + ("; o scale-down exigirá aprovação humana na "
                                               "aplicação" if needs_approval else ""))
            elif needs_approval:
                decision.approval_required = True
                existing = self._pending_for(decision.signature)
                if existing is not None:
                    decision.action = Action.HOLD
                    decision.pending_decision_id = existing.decision_id
                    decision.note = f"aguardando aprovação humana da decisão {existing.decision_id}"
                else:
                    self.pending[decision.decision_id] = decision
                    decision.note = "scale-down exige aprovação humana: decisão registrada como pendente"
                for change in changes:
                    self._reset_after_action(change.layer, now)
            else:
                for change in changes:
                    self.profile = self.profile.with_value(change.layer, change.to_value)
                    self._reset_after_action(change.layer, now)
                decision.applied = True
                decision.cost_after = round(self.cost().total, 2)
                decision.note = "ação aplicada automaticamente pelo motor de auto scaling"
        elif limit_changes:
            decision.action = Action.BLOCKED_LIMIT
            decision.changes = limit_changes
            decision.reasons = _flatten(limit_changes)
            decision.note = "ação bloqueada pelos limites mínimo/máximo das camadas"
            for change in limit_changes:
                self._reset_after_action(change.layer, now)
        else:
            decision.action = Action.HOLD if (stabilizing or holding) else Action.NOOP
            decision.note = ("janela de estabilização/cooldown em andamento: aguardando "
                             "confirmação do sinal"
                             if decision.action is Action.HOLD
                             else "métricas dentro da faixa de histerese: sem ação")

        self._record(decision)
        return decision

    def run(self, samples: Sequence[MetricSample]) -> List[Decision]:
        return [self.evaluate(sample) for sample in samples]

    # ------------------------------------------------------------------ aprovação
    def approve(self, decision_id: str, approver: str = "operador",
                when: Optional[datetime] = None, note: str = "") -> Decision:
        """Aprovação humana de decisão pendente (scale-down ou acima do teto)."""
        decision = self.pending.get(decision_id)
        if decision is None:
            raise KeyError(f"decisão pendente não encontrada: {decision_id}")
        if self.policy.dry_run:
            raise RuntimeError("DRY-RUN ativo: desative o dry_run (set_mode) e reavalie antes de aprovar")
        when = when or utcnow()
        for change in decision.changes:
            limit = self.policy.limits[change.layer]
            if change.to_value > limit.maximum + 1e-9 or change.to_value < limit.minimum - 1e-9:
                change.detail = ((change.detail + " | ") if change.detail else "") + \
                    "aprovado fora do envelope de limites (registrado na auditoria)"
            self.profile = self.profile.with_value(change.layer, change.to_value)
            change.blocked = False
            self._reset_after_action(change.layer, when)
        decision.approved = True
        decision.approved_by = approver
        decision.applied = True
        decision.approval_required = False
        decision.cost_after = round(self.cost().total, 2)
        decision.note = (decision.note + f" | aprovada por {approver}").strip(" |")
        if note:
            decision.note += f": {note}"
        self.pending.pop(decision_id, None)
        self._projection = self.profile
        self.audit.record_approval(decision, approver, note)
        return decision

    def deny(self, decision_id: str, approver: str = "operador", note: str = "") -> Decision:
        decision = self.pending.pop(decision_id, None)
        if decision is None:
            raise KeyError(f"decisão pendente não encontrada: {decision_id}")
        decision.approved = False
        decision.approved_by = approver
        decision.approval_required = False
        decision.note = (decision.note + f" | recusada por {approver}").strip(" |")
        if note:
            decision.note += f": {note}"
        self.audit.record_denial(decision, approver, note)
        return decision

    # ------------------------------------------------------------------ interno
    def _next_id(self, when: datetime) -> str:
        self._seq += 1
        return f"dec-{self._seq:05d}-{when.strftime('%Y%m%d%H%M%S')}"

    def _pending_for(self, signature) -> Optional[Decision]:
        if signature is None:
            return None
        for decision in self.pending.values():
            if decision.signature == signature and not decision.applied:
                return decision
        return None

    def _reset_after_action(self, layer_name: str, when: datetime) -> None:
        st = self._state[layer_name]
        st.last_action_at = when
        st.breach_since = when
        # breach_direction é preservado: nova ação exige nova janela completa

    def _record(self, decision: Decision) -> None:
        self.history.append(decision)
        self.audit.record_decision(decision)

    @staticmethod
    def _slack(layer_name: str, sample: MetricSample, cap: CapacityReport) -> float:
        if layer_name == Layer.HOT.value:
            return 100.0 / max(sample.hot_disk_pct, 1.0)
        return cap.eps_per_layer.get(layer_name, 0.0) / max(sample.eps, 1.0)

    def _signals(self, sample: MetricSample,
                 cap: CapacityReport) -> Dict[str, Tuple[List[Reason], List[Reason]]]:
        p = self.policy
        eps_ratio = (sample.eps / cap.eps_max) if cap.eps_max > 0 else 0.0
        eps_values = cap.eps_per_layer
        eps_min = min(eps_values.values()) if eps_values else 0.0
        bottleneck = [n for n, v in eps_values.items() if v <= eps_min * 1.02 + 1e-9]
        idle_ok = (eps_ratio <= p.eps_down_ratio
                   and sample.queue_depth <= p.queue_down
                   and sample.ingest_latency_ms <= p.latency_down_ms
                   and sample.cpu_pct <= p.cpu_down_pct
                   and sample.memory_pct <= p.mem_down_pct)

        signals: Dict[str, Tuple[List[Reason], List[Reason]]] = {}
        for layer in SCALABLE_LAYERS:
            name = layer.value
            ups: List[Reason] = []
            downs: List[Reason] = []
            if layer is Layer.HOT:
                if sample.hot_disk_pct >= p.disk_up_pct:
                    ups.append(Reason("hot_disk_pct", sample.hot_disk_pct, p.disk_up_pct,
                                      f"armazenamento hot em {sample.hot_disk_pct:.0f}% da capacidade"))
                if sample.hot_disk_pct <= p.disk_down_pct and idle_ok:
                    downs.append(Reason("hot_disk_pct", sample.hot_disk_pct, p.disk_down_pct,
                                        "armazenamento hot com folga"))
            else:
                if name in bottleneck and eps_ratio >= p.eps_up_ratio:
                    ups.append(Reason("eps_ratio", round(eps_ratio, 3), p.eps_up_ratio,
                                      f"EPS {sample.eps:.0f}/s = {eps_ratio * 100:.0f}% da capacidade"))
                if name == Layer.INGEST.value and sample.queue_depth >= p.queue_up:
                    ups.append(Reason("queue_depth", sample.queue_depth, p.queue_up,
                                      "fila de ingestão acima do limite"))
                if name == Layer.INGEST.value and sample.ingest_latency_ms >= p.latency_up_ms:
                    ups.append(Reason("ingest_latency_ms", sample.ingest_latency_ms, p.latency_up_ms,
                                      "latência de ingestão acima do limite"))
                if name in bottleneck and sample.cpu_pct >= p.cpu_up_pct:
                    ups.append(Reason("cpu_pct", sample.cpu_pct, p.cpu_up_pct,
                                      f"CPU em {sample.cpu_pct:.0f}%"))
                if name in bottleneck and sample.memory_pct >= p.mem_up_pct:
                    ups.append(Reason("memory_pct", sample.memory_pct, p.mem_up_pct,
                                      f"memória em {sample.memory_pct:.0f}%"))
                if idle_ok:
                    downs.append(Reason("eps_ratio", round(eps_ratio, 3), p.eps_down_ratio,
                                        "carga baixa: EPS, fila, latência, CPU e memória com folga"))
            signals[name] = (ups, downs)
        return signals


def replace_policy(policy: ScalingPolicy, **changes: Any) -> ScalingPolicy:
    """Substitui campos da política revalidando o objeto (via dataclasses.replace)."""
    from dataclasses import replace as _replace
    return _replace(policy, **changes)


def _num(value: float) -> Any:
    f = float(value)
    return int(f) if f.is_integer() else round(f, 2)