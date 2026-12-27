"""Linha do tempo correlacionada: janela temporal + pivôs (usuário, ativo, IP, processo)."""
from __future__ import annotations

import math
from dataclasses import dataclass
from datetime import timedelta
from typing import Any, Iterable

from .models import PIVOT_KINDS, TimelineEvent, iso


@dataclass
class Timeline:
    window: dict[str, Any]
    pivots: list[str]
    events: list[TimelineEvent]
    links: dict[str, list[str]]
    counts: dict[str, Any]
    gaps: list[dict[str, Any]]
    mean_gap_min: float
    cohesion: float
    truncated: bool

    def to_dict(self) -> dict:
        return {
            "window": self.window,
            "pivots": self.pivots,
            "events": [e.to_dict() for e in self.events],
            "links": self.links,
            "counts": self.counts,
            "gaps": self.gaps,
            "mean_gap_min": self.mean_gap_min,
            "cohesion": self.cohesion,
            "truncated": self.truncated,
        }


def build_timeline(seed: TimelineEvent, events: Iterable[TimelineEvent], *,
                   window_before_min: int = 120,
                   window_after_min: int = 30,
                   max_events: int = 500) -> Timeline:
    """Seleciona os eventos que caem na janela e compartilham ao menos um pivô com o alerta."""
    anchor = seed.when
    start = anchor - timedelta(minutes=window_before_min)
    end = anchor + timedelta(minutes=window_after_min)
    pivots = {e.id for e in seed.entities if e.kind in PIVOT_KINDS}

    selected: list[TimelineEvent] = []
    links: dict[str, list[str]] = {}

    for ev in events:
        if not (start <= ev.when <= end):
            continue
        shared = sorted(pivots & ev.entity_ids())
        if not shared:
            continue
        selected.append(ev)
        links[ev.event_id] = shared

    selected.sort(key=lambda e: (e.when, e.event_id))
    truncated = len(selected) > max_events
    if truncated:
        selected = selected[:max_events]
        kept = {e.event_id for e in selected}
        links = {k: v for k, v in links.items() if k in kept}

    gaps = []
    for a, b in zip(selected, selected[1:]):
        gaps.append({
            "from": a.event_id, "to": b.event_id,
            "minutes": round((b.when - a.when).total_seconds() / 60.0, 2),
        })

    mean_gap = sum(g["minutes"] for g in gaps) / len(gaps) if gaps else 0.0

    if selected:
        dist = [abs((e.when - anchor).total_seconds()) / 60.0 for e in selected]
        mean_dist = sum(dist) / len(dist)
        cohesion = round(math.exp(-(0.6 * mean_gap + 0.4 * mean_dist) / 45.0), 4)
    else:
        cohesion = 0.0

    by_sev: dict[str, int] = {}
    by_src: dict[str, int] = {}
    for e in selected:
        by_sev[e.severity] = by_sev.get(e.severity, 0) + 1
        by_src[e.source] = by_src.get(e.source, 0) + 1

    return Timeline(
        window={
            "start": iso(start), "end": iso(end), "anchor": iso(anchor),
            "before_min": window_before_min, "after_min": window_after_min,
        },
        pivots=sorted(pivots),
        events=selected,
        links=links,
        counts={"total": len(selected), "by_severity": by_sev, "by_source": by_src},
        gaps=gaps,
        mean_gap_min=round(mean_gap, 2),
        cohesion=cohesion,
        truncated=truncated,
    )
