"""Motor de RCA do ORI SIEM: orquestra timeline, grafo, hipóteses, playbook e auditoria."""
from __future__ import annotations

from datetime import datetime, timezone

from .actions import ACTION_CATALOG, ActionGate
from .graph import build_graph
from .models import TimelineEvent, iso
from .playbooks import PLAYBOOKS
from .scoring import score_hypotheses
from .timeline import build_timeline


class RCAEngine:
    VERSION = "1.0.0"

    def __init__(self, store, *, providers: dict | None = None, weights: dict | None = None,
                 config: dict | None = None) -> None:
        self.store = store
        self.providers = dict(providers or {})
        self.weights = dict(weights or {})
        self.config = {
            "window_before_min": 120,
            "window_after_min": 30,
            "max_events": 500,
            "max_hops": 3,
            "min_score": 12.0,
        }
        if config:
            self.config.update(config)
        self.gate = ActionGate(store)

    # -- utilidades ------------------------------------------------------
    @staticmethod
    def _as_event(obj) -> TimelineEvent:
        return obj if isinstance(obj, TimelineEvent) else TimelineEvent.from_dict(obj)

    def _provider(self, name: str, default, **kwargs):
        fn = self.providers.get(name)
        if not callable(fn):
            return default
        try:
            value = fn(**kwargs)
        except Exception:
            return default
        return default if value is None else value

    @staticmethod
    def _target_for(action: str, seed: TimelineEvent) -> str:
        kind = ACTION_CATALOG[action]["target_kind"]
        for ent in seed.entities:
            if ent.kind == kind:
                return ent.value
        return seed.entities[0].value if seed.entities else "desconhecido"

    def _context(self, seed: TimelineEvent, timeline, graph, cti, changes, observability, baseline) -> dict:
        mitre: set[str] = set(seed.mitre)
        for ev in timeline.events:
            mitre.update(ev.mitre)
        return {
            "seed": seed,
            "events": timeline.events,
            "window": timeline.window,
            "cohesion": timeline.cohesion,
            "blast_score": graph["blast_radius"]["score"],
            "cti_malicious": [c for c in cti if str(c.get("verdict", "")).lower() == "malicious"],
            "cti_all": list(cti),
            "changes": list(changes),
            "obs": list(observability),
            "mitre": mitre,
            "baseline_benign": bool(baseline.get("known_benign")),
        }

    # -- execução --------------------------------------------------------
    def run(self, case_id: str, seed, events, *, cti=None, changes=None, observability=None,
            baseline=None, actor: str = "engine", persist: bool = True) -> dict:
        seed_ev = self._as_event(seed)
        events = [self._as_event(e) for e in events]

        cti = list(cti) if cti is not None else list(self._provider("cti", [], seed=seed_ev))
        changes = list(changes) if changes is not None else list(self._provider("changes", [], seed=seed_ev))
        observability = (list(observability) if observability is not None
                         else list(self._provider("observability", [], seed=seed_ev)))
        baseline = dict(baseline) if baseline is not None else dict(self._provider("baseline", {}) or {})

        timeline = build_timeline(
            seed_ev, events,
            window_before_min=self.config["window_before_min"],
            window_after_min=self.config["window_after_min"],
            max_events=self.config["max_events"],
        )
        graph = build_graph(seed_ev, timeline, max_hops=self.config["max_hops"])
        ctx = self._context(seed_ev, timeline, graph, cti, changes, observability, baseline)
        hypotheses = score_hypotheses(ctx, self.weights, self.config["min_score"])

        playbooks, seen = [], set()
        for h in hypotheses:
            pb = PLAYBOOKS.get(h["playbook"])
            if pb and pb["id"] not in seen:
                playbooks.append(pb)
                seen.add(pb["id"])

        # Somente proposta — nada é executado sem aprovação humana.
        actions = []
        top = hypotheses[0] if hypotheses else None
        if top:
            pb = PLAYBOOKS.get(top["playbook"])
            for step in (pb or {}).get("steps", []):
                if step.get("action"):
                    actions.append(self.gate.propose(
                        case_id, step["action"],
                        target=self._target_for(step["action"], seed_ev),
                        rationale=(f"Hipótese #{top['rank']} ({top['title']}) · "
                                   f"passo {step['order']}: {step['title']}"),
                    ))

        next_checks: list[str] = []
        for h in hypotheses[:3]:
            for c in h["checks"]:
                if c not in next_checks:
                    next_checks.append(c)

        rca = {
            "case_id": case_id,
            "version": self.VERSION,
            "generated_at": iso(datetime.now(timezone.utc)),
            "seed": seed_ev.to_dict(),
            "window": timeline.window,
            "timeline": timeline.to_dict(),
            "graph": graph,
            "blast_radius": graph["blast_radius"],
            "metrics": {
                "events": timeline.counts["total"],
                "temporal_cohesion": timeline.cohesion,
                "mean_gap_min": timeline.mean_gap_min,
                "cti_malicious": len(ctx["cti_malicious"]),
                "hypotheses": len(hypotheses),
                "actions_pending": len(actions),
            },
            "hypotheses": hypotheses,
            "playbooks": playbooks,
            "next_checks": next_checks,
            "actions": actions,
            "baseline": baseline,
        }

        entry = self.store.append_audit(case_id, actor, "rca.run", {
            "hypotheses": len(hypotheses),
            "top": top["id"] if top else None,
            "top_score": top["score"] if top else None,
            "actions_pending": len(actions),
            "window": timeline.window,
        })
        rca["audit"] = {"entries": len(self.store.read_audit(case_id)), "head": entry["hash"]}

        if persist:
            self.store.save_rca(case_id, rca)
        return rca
