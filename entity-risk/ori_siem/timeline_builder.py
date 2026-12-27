"""ORI SIEM — linha do tempo unificada de investigação (implementação original).

Conceito público de referência: timelines persistentes de caça (SIEMs de mercado) e
timeline do caso com cadeia de causalidade (XDRs de mercado). Implementação própria:
une sinais, eventos de contexto, notas, enriquecimentos e marcos de risco numa
única linha cronológica e agrupa entradas correlacionadas por entidade e janela.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Iterable, Optional

from .models import (
    SEVERITY_RANK,
    SEVERITY_WEIGHT,
    AnalystNote,
    ContextEvent,
    Signal,
    iso,
    parse_ts,
)

KIND_ORDER = {"risk_shift": 0, "signal": 1, "hunt_result": 2, "enrichment": 3, "note": 4, "event": 5}


@dataclass
class TimelineEntry:
    ts: datetime
    kind: str
    title: str
    entity_keys: tuple[str, ...] = ()
    severity: str = "informational"
    ref_id: str = ""
    detail: dict = field(default_factory=dict)
    cluster_id: str = ""

    def to_dict(self) -> dict:
        return {
            "ts": iso(self.ts),
            "kind": self.kind,
            "title": self.title,
            "entity_keys": list(self.entity_keys),
            "severity": self.severity,
            "ref_id": self.ref_id,
            "detail": self.detail,
            "cluster_id": self.cluster_id,
        }


@dataclass
class TimelineCluster:
    cluster_id: str
    entity_keys: list[str]
    start: datetime
    end: datetime
    severity: str
    score: float
    entries: list[TimelineEntry] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "cluster_id": self.cluster_id,
            "entity_keys": self.entity_keys,
            "start": iso(self.start),
            "end": iso(self.end),
            "severity": self.severity,
            "score": round(self.score, 3),
            "entry_count": len(self.entries),
            "entry_refs": [e.ref_id for e in self.entries],
        }


@dataclass
class TimelineDocument:
    entries: list[TimelineEntry]
    clusters: list[TimelineCluster]
    gaps: list[tuple[datetime, datetime]]
    entities: list[str]

    def to_dict(self) -> dict:
        return {
            "entry_count": len(self.entries),
            "entries": [e.to_dict() for e in self.entries],
            "clusters": [c.to_dict() for c in self.clusters],
            "gaps": [{"from": iso(a), "to": iso(b)} for a, b in self.gaps],
            "entities": self.entities,
        }


class TimelineBuilder:
    def __init__(self, link_window_minutes: int = 120, gap_threshold_minutes: int = 720,
                 min_cluster_entries: int = 2):
        self.link_window = timedelta(minutes=link_window_minutes)
        self.gap_threshold = timedelta(minutes=gap_threshold_minutes)
        self.min_cluster_entries = min_cluster_entries

    def build(self, signals: Iterable[Signal] = (), events: Iterable[ContextEvent] = (),
              notes: Iterable[AnalystNote] = (), enrichments: Iterable = (), hunt_results: Iterable[dict] = (),
              assessments: Iterable = (), now=None) -> TimelineDocument:
        entries: list[TimelineEntry] = []

        for s in signals:
            entries.append(TimelineEntry(
                ts=s.ts, kind="signal", title=s.title, entity_keys=tuple(r.key for r in s.entities),
                severity=s.severity, ref_id=s.signal_id,
                detail={"rule_id": s.rule_id, "mitre_tactic": s.mitre_tactic,
                        "mitre_technique": s.mitre_technique, "confidence": s.confidence},
            ))
        for ev in events:
            entries.append(TimelineEntry(
                ts=ev.ts, kind="event", title=ev.summary, entity_keys=tuple(r.key for r in ev.entities),
                ref_id=ev.event_id, detail={"dataset": ev.dataset},
            ))
        for note in notes:
            entries.append(TimelineEntry(
                ts=note.ts, kind="note", title=note.text[:120], entity_keys=tuple(r.key for r in note.entities),
                ref_id=note.note_id, detail={"author": note.author},
            ))
        for rec in enrichments:
            entries.append(TimelineEntry(
                ts=rec.generated_at, kind="enrichment", title=f"{rec.provider} enriqueceu {rec.entity_key}",
                entity_keys=(rec.entity_key,), ref_id=f"enr-{rec.entity_key}-{rec.provider}",
                detail=dict(rec.fields),
            ))
        for item in hunt_results:
            entries.append(TimelineEntry(
                ts=parse_ts(item["ts"]), kind="hunt_result", title=item.get("title", ""),
                entity_keys=tuple(item.get("entity_keys", ())), ref_id=item.get("ref_id", ""),
                detail=dict(item.get("detail", {})),
            ))

        assessments = list(assessments)
        if assessments:
            stamp = parse_ts(now) if now is not None else max(
                (e.ts for e in entries), default=datetime.now(timezone.utc)
            )
            for a in assessments:
                if a.band not in ("high", "critical"):
                    continue
                severity = "critical" if a.band == "critical" else "high"
                entries.append(TimelineEntry(
                    ts=stamp, kind="risk_shift",
                    title=f"Risco {a.band} para {a.entity.key} ({a.score:.1f}/100)",
                    entity_keys=(a.entity.key,), severity=severity, ref_id=f"risk-{a.entity.key}",
                    detail={"score": round(a.score, 2), "band": a.band},
                ))

        entries.sort(key=lambda e: (e.ts, KIND_ORDER.get(e.kind, 9), e.ref_id, e.title))
        clusters = self._cluster(entries)
        gaps = self._gaps(entries)
        entities = sorted({k for e in entries for k in e.entity_keys})
        return TimelineDocument(entries=entries, clusters=clusters, gaps=gaps, entities=entities)

    def _cluster(self, entries: list[TimelineEntry]) -> list[TimelineCluster]:
        n = len(entries)
        parent = list(range(n))

        def find(i: int) -> int:
            while parent[i] != i:
                parent[i] = parent[parent[i]]
                i = parent[i]
            return i

        def union(a: int, b: int) -> None:
            ra, rb = find(a), find(b)
            if ra != rb:
                parent[max(ra, rb)] = min(ra, rb)

        index: dict[str, list[int]] = {}
        for i, entry in enumerate(entries):
            for key in entry.entity_keys:
                for j in index.get(key, ()):
                    if entry.ts - entries[j].ts <= self.link_window:
                        union(i, j)
                index.setdefault(key, []).append(i)

        groups: dict[int, list[int]] = {}
        for i in range(n):
            groups.setdefault(find(i), []).append(i)

        candidates: list[tuple[datetime, list[int]]] = []
        for members in groups.values():
            if len(members) < self.min_cluster_entries:
                continue
            top_severity = max((SEVERITY_RANK[entries[i].severity] for i in members), default=0)
            if top_severity < SEVERITY_RANK["medium"]:
                continue
            candidates.append((entries[members[0]].ts, members))

        candidates.sort(key=lambda item: item[0])
        clusters: list[TimelineCluster] = []
        for position, (_, members) in enumerate(candidates, start=1):
            cluster_id = f"C-{position:03d}"
            cluster_entries = [entries[i] for i in members]
            for entry in cluster_entries:
                entry.cluster_id = cluster_id
            entity_keys = sorted({k for e in cluster_entries for k in e.entity_keys})
            severity = max((e.severity for e in cluster_entries), key=lambda s: SEVERITY_RANK[s])
            score = sum(SEVERITY_WEIGHT[e.severity] for e in cluster_entries if e.kind == "signal")
            clusters.append(TimelineCluster(
                cluster_id=cluster_id, entity_keys=entity_keys,
                start=cluster_entries[0].ts, end=cluster_entries[-1].ts,
                severity=severity, score=score, entries=cluster_entries,
            ))
        return clusters

    def _gaps(self, entries: list[TimelineEntry]) -> list[tuple[datetime, datetime]]:
        gaps: list[tuple[datetime, datetime]] = []
        for previous, current in zip(entries, entries[1:]):
            if current.ts - previous.ts > self.gap_threshold:
                gaps.append((previous.ts, current.ts))
        return gaps


def render_text(document: TimelineDocument) -> str:
    """Renderização textual determinística da linha do tempo (para console/arquivo)."""
    lines: list[str] = []
    for cluster in document.clusters:
        lines.append(
            f"[{cluster.cluster_id}] {iso(cluster.start)} -> {iso(cluster.end)} | "
            f"severidade={cluster.severity} | score={cluster.score:.2f} | "
            f"entidades={', '.join(cluster.entity_keys)}"
        )
        for entry in cluster.entries:
            lines.append(f"    {iso(entry.ts)[11:19]} {entry.kind:<11} {entry.title}")
    if document.gaps:
        lines.append("Lacunas de investigação:")
        for start, end in document.gaps:
            lines.append(f"    {iso(start)} -> {iso(end)}")
    return "\n".join(lines)