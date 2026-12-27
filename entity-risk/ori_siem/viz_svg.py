"""ORI SIEM — visualizações SVG originais (sem dependências externas).

Equivalências de conceito (não de layout): barras de risco por entidade, pistas
de linha do tempo por entidade, grafo de vínculos e matriz de cobertura de caça.
Todo texto é escapado; os arquivos são XML válido e acessível (title/desc).
"""
from __future__ import annotations

import math
from xml.sax.saxutils import escape

from .models import iso

PALETTE = {
    "informational": "#64748b", "low": "#3b82f6", "medium": "#eab308",
    "high": "#f97316", "critical": "#ef4444",
}
BG = "#0f172a"
FG = "#e2e8f0"
MUTED = "#94a3b8"
GRID = "#1e293b"
FONT = "font-family='Segoe UI, Helvetica, Arial, sans-serif'"


def _svg(width: int, height: int, title: str, desc: str, body: str) -> str:
    return (
        f"<svg xmlns='http://www.w3.org/2000/svg' width='{width}' height='{height}' "
        f"viewBox='0 0 {width} {height}' role='img' aria-label='{escape(title)}'>"
        f"<title>{escape(title)}</title><desc>{escape(desc)}</desc>"
        f"<rect width='{width}' height='{height}' fill='{BG}'/>{body}</svg>"
    )


def risk_bars(assessments, width: int = 820) -> str:
    row_h = 30
    top = 54
    height = top + row_h * max(len(assessments), 1) + 20
    bar_w = width - 300
    parts = [f"<text x='20' y='30' fill='{FG}' {FONT} font-size='16' font-weight='600'>ORI SIEM — risco de entidades</text>"]
    for index, item in enumerate(assessments):
        y = top + index * row_h
        w = max(2.0, bar_w * item.score / 100.0)
        parts.append(f"<text x='20' y='{y + 16}' fill='{FG}' {FONT} font-size='12'>{escape(item.entity.key)}</text>")
        parts.append(f"<rect x='230' y='{y + 4}' width='{bar_w}' height='14' rx='3' fill='{GRID}'/>")
        parts.append(
            f"<rect x='230' y='{y + 4}' width='{w:.1f}' height='14' rx='3' fill='{PALETTE[item.band]}'>"
            f"<title>{escape(item.entity.key)} — score {item.score:.1f} ({escape(item.band)})</title></rect>"
        )
        parts.append(f"<text x='{238 + bar_w}' y='{y + 16}' fill='{MUTED}' {FONT} font-size='12'>{item.score:.1f}</text>")
    return _svg(width, height, "Risco de entidades", "Barras horizontais do score de risco 0-100 por entidade.", "".join(parts))


def timeline_swimlanes(document, width: int = 1100, max_lanes: int = 8) -> str:
    entries = document.entries
    title = "ORI SIEM — linha do tempo unificada"
    if not entries:
        body = f"<text x='20' y='60' fill='{MUTED}' {FONT} font-size='13'>Sem entradas.</text>"
        return _svg(width, 110, title, "Linha do tempo vazia.", body)

    lanes = document.entities[:max_lanes] or ["(sem entidade)"]
    lane_h = 46
    top = 84
    left = 210
    right = 30
    plot_w = width - left - right
    height = top + lane_h * len(lanes) + 34
    t0, t1 = entries[0].ts, entries[-1].ts
    span = max((t1 - t0).total_seconds(), 1.0)

    def x_of(ts):
        return left + plot_w * ((ts - t0).total_seconds() / span)

    parts = [
        f"<text x='20' y='28' fill='{FG}' {FONT} font-size='16' font-weight='600'>{escape(title)}</text>",
        f"<text x='20' y='50' fill='{MUTED}' {FONT} font-size='11'>{len(entries)} entradas · "
        f"{len(document.clusters)} agrupamentos · {len(document.gaps)} lacunas</text>",
    ]
    for step in range(6):
        x = left + plot_w * step / 5.0
        ts = t0 + (t1 - t0) * (step / 5.0)
        parts.append(f"<line x1='{x:.1f}' y1='{top - 14}' x2='{x:.1f}' y2='{height - 20}' stroke='{GRID}' stroke-width='1'/>")
        parts.append(f"<text x='{x:.1f}' y='{top - 20}' fill='{MUTED}' {FONT} font-size='10' text-anchor='middle'>{escape(iso(ts)[11:16])}</text>")

    for index, key in enumerate(lanes):
        y = top + index * lane_h
        parts.append(f"<rect x='0' y='{y - 4}' width='{width}' height='{lane_h - 8}' fill='{GRID}' opacity='0.35'/>")
        parts.append(f"<text x='16' y='{y + 18}' fill='{FG}' {FONT} font-size='11'>{escape(key)}</text>")
        for entry in entries:
            if key not in entry.entity_keys:
                continue
            cx = x_of(entry.ts)
            color = PALETTE.get(entry.severity, PALETTE["informational"])
            parts.append(
                f"<circle cx='{cx:.1f}' cy='{y + 12}' r='5' fill='{color}' stroke='{BG}' stroke-width='1'>"
                f"<title>{escape(iso(entry.ts)[11:19])} · {escape(entry.kind)} · {escape(entry.title)}</title></circle>"
            )
    return _svg(width, height, title,
                "Pistas por entidade ao longo do tempo; cada ponto é uma entrada do caso.", "".join(parts))


def entity_graph(assessments, relations=None, width: int = 760, height: int = 470) -> str:
    title = "ORI SIEM — grafo de entidades e vínculos"
    nodes = list(assessments)[:12]
    if not nodes:
        body = f"<text x='20' y='60' fill='{MUTED}' {FONT} font-size='13'>Sem entidades.</text>"
        return _svg(width, 110, title, "Grafo vazio.", body)

    cx, cy = width / 2.0, height / 2.0 + 12
    radius = min(width, height) / 2.0 - 70
    positions = {}
    for index, item in enumerate(nodes):
        angle = 2 * math.pi * index / len(nodes) - math.pi / 2
        positions[item.entity.key] = (cx + radius * math.cos(angle), cy + radius * math.sin(angle))

    parts = [f"<text x='20' y='28' fill='{FG}' {FONT} font-size='16' font-weight='600'>{escape(title)}</text>"]
    for src, targets in (relations or {}).items():
        for dst, _factor in targets:
            if src in positions and dst in positions:
                (x1, y1), (x2, y2) = positions[src], positions[dst]
                parts.append(f"<line x1='{x1:.1f}' y1='{y1:.1f}' x2='{x2:.1f}' y2='{y2:.1f}' stroke='{MUTED}' stroke-width='1' opacity='0.5'/>")
    for item in nodes:
        x, y = positions[item.entity.key]
        r = 8 + 16 * (item.score / 100.0)
        parts.append(
            f"<circle cx='{x:.1f}' cy='{y:.1f}' r='{r:.1f}' fill='{PALETTE[item.band]}' opacity='0.85'>"
            f"<title>{escape(item.entity.key)} — {item.score:.1f} ({escape(item.band)})</title></circle>"
        )
        parts.append(f"<text x='{x:.1f}' y='{y + r + 14:.1f}' fill='{FG}' {FONT} font-size='10' text-anchor='middle'>{escape(item.entity.key)}</text>")
    return _svg(width, height, title,
                "Nós dimensionados pelo score de risco; arestas são vínculos declarados entre entidades.", "".join(parts))


def hunt_matrix(plan, result, width: int = 860) -> str:
    title = "ORI SIEM — cobertura do hunting assistido"
    row_h = 28
    top = 84
    height = top + row_h * max(len(result.query_results), 1) + 24
    parts = [
        f"<text x='20' y='28' fill='{FG}' {FONT} font-size='16' font-weight='600'>{escape(title)}</text>",
        f"<text x='20' y='50' fill='{MUTED}' {FONT} font-size='11'>{escape(plan.plan_id)} · {escape(plan.name)} · "
        f"técnica {escape(plan.technique)} · veredito {escape(result.verdict)}</text>",
        f"<text x='20' y='74' fill='{MUTED}' {FONT} font-size='10'>consulta</text>",
        f"<text x='170' y='74' fill='{MUTED}' {FONT} font-size='10'>dataset</text>",
        f"<text x='430' y='74' fill='{MUTED}' {FONT} font-size='10'>veredito</text>",
        f"<text x='560' y='74' fill='{MUTED}' {FONT} font-size='10'>eventos</text>",
    ]
    for index, item in enumerate(result.query_results):
        y = top + index * row_h
        color = PALETTE["critical"] if item.verdict == "confirmado" else (
            PALETTE["medium"] if item.verdict == "parcial" else PALETTE["informational"])
        parts.append(f"<text x='20' y='{y + 12}' fill='{FG}' {FONT} font-size='11'>{escape(item.query_id)}</text>")
        parts.append(f"<text x='170' y='{y + 12}' fill='{FG}' {FONT} font-size='11'>{escape(item.dataset)}</text>")
        parts.append(f"<rect x='430' y='{y}' width='110' height='16' rx='3' fill='{color}'/>")
        parts.append(f"<text x='560' y='{y + 12}' fill='{MUTED}' {FONT} font-size='11'>{item.matched}</text>")
    return _svg(width, height, title, "Matriz de cobertura das consultas do plano de caça.", "".join(parts))