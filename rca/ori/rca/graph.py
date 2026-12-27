"""Grafo de entidades e raio de impacto (blast radius) — BFS limitado em saltos."""
from __future__ import annotations

from collections import deque
from typing import Any

from .models import Entity

CRITICALITY = {
    "user": 0.90, "asset": 1.00, "ip": 0.50, "process": 0.70,
    "file": 0.50, "domain": 0.60, "cloud_resource": 0.95,
}
DECAY = 0.55
SATURATION = 4.0


def build_graph(seed, timeline, *, max_hops: int = 3) -> dict[str, Any]:
    nodes: dict[str, dict] = {}
    edge_weight: dict[tuple[str, str], int] = {}

    def touch(ent: Entity, ts: str) -> dict:
        node = nodes.get(ent.id)
        if node is None:
            node = {"id": ent.id, "kind": ent.kind, "value": ent.value,
                    "risk": float(ent.risk), "events": 0,
                    "first_seen": ts, "last_seen": ts, "seed": False}
            nodes[ent.id] = node
        node["events"] += 1
        node["first_seen"] = min(node["first_seen"], ts)
        node["last_seen"] = max(node["last_seen"], ts)
        node["risk"] = max(node["risk"], float(ent.risk))
        return node

    for ent in seed.entities:
        touch(ent, seed.ts)["seed"] = True

    for ev in timeline.events:
        for ent in ev.entities:
            touch(ent, ev.ts)
        ids = [e.id for e in ev.entities]
        for i in range(len(ids)):
            for j in range(i + 1, len(ids)):
                key = tuple(sorted((ids[i], ids[j])))
                edge_weight[key] = edge_weight.get(key, 0) + 1

    adjacency: dict[str, set[str]] = {nid: set() for nid in nodes}
    for a, b in edge_weight:
        adjacency[a].add(b)
        adjacency[b].add(a)

    seed_ids = [e.id for e in seed.entities if e.id in nodes]
    hops: dict[str, int] = {sid: 0 for sid in seed_ids}
    queue = deque(seed_ids)
    while queue:
        cur = queue.popleft()
        if hops[cur] >= max_hops:
            continue
        for nxt in sorted(adjacency.get(cur, ())):
            if nxt not in hops:
                hops[nxt] = hops[cur] + 1
                queue.append(nxt)

    for nid, node in nodes.items():
        node["hop"] = hops.get(nid, -1)

    raw = sum(CRITICALITY.get(nodes[nid]["kind"], 0.5) * (DECAY ** h)
              for nid, h in hops.items() if h > 0)
    blast_score = round(raw / (raw + SATURATION), 4) if raw > 0 else 0.0

    tiers: dict[int, list[str]] = {}
    for nid, h in sorted(hops.items(), key=lambda kv: (kv[1], kv[0])):
        tiers.setdefault(h, []).append(nid)
    tier_list = [{"hop": h, "count": len(ids), "entities": ids}
                 for h, ids in sorted(tiers.items())]

    nodes_out = sorted(
        (n for n in nodes.values() if n["hop"] >= 0),
        key=lambda n: (n["hop"], -n["risk"], n["id"]),
    )
    edges_out = [
        {"source": a, "target": b, "weight": w, "relation": "co_ocorrencia"}
        for (a, b), w in sorted(edge_weight.items())
        if nodes[a]["hop"] >= 0 and nodes[b]["hop"] >= 0
    ]

    by_kind: dict[str, int] = {}
    for n in nodes_out:
        by_kind[n["kind"]] = by_kind.get(n["kind"], 0) + 1

    narrative = (
        f"Raio de impacto {blast_score * 100:.0f}/100: {len(nodes_out)} entidades alcançadas "
        f"em até {max_hops} salto(s) a partir de {len(seed_ids)} entidade(s) do alerta; "
        f"{len(edges_out)} relações de coocorrência."
    )

    return {
        "nodes": nodes_out,
        "edges": edges_out,
        "blast_radius": {
            "score": blast_score,
            "max_hops": max_hops,
            "tiers": tier_list,
            "counts": {"nodes": len(nodes_out), "edges": len(edges_out), "by_kind": by_kind},
            "narrative": narrative,
        },
    }
