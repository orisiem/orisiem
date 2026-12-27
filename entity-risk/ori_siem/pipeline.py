"""ORI SIEM — orquestração do pacote de análise (risco, enriquecimento, caça, timeline)."""
from __future__ import annotations

import json
from datetime import datetime
from pathlib import Path

from . import io as ori_io
from .enrichment import (
    AssetEnricher, EnrichmentPipeline, GeoEnricher, HashIntelEnricher,
    IdentityEnricher, IpIntelEnricher,
)
from .hunt_assisted import HuntPlanner, HuntRunner
from .models import Hypothesis, iso, parse_ts
from .risk_engine import RiskConfig, RiskEngine
from .timeline_builder import TimelineBuilder, render_text
from .viz_svg import entity_graph, hunt_matrix, risk_bars, timeline_swimlanes

DEFAULT_NOW = "2026-12-27T12:00:00Z"


def _build_enrichers(data: Path) -> EnrichmentPipeline:
    return EnrichmentPipeline([
        AssetEnricher(ori_io.read_json(data / "assets.json", default={})),
        IdentityEnricher(ori_io.read_json(data / "identities.json", default={})),
        IpIntelEnricher(ori_io.read_json(data / "ip_intel.json", default={})),
        HashIntelEnricher(ori_io.read_json(data / "hash_intel.json", default={})),
        GeoEnricher(ori_io.read_json(data / "geo.json", default={})),
    ])


def _markdown_summary(result: dict) -> str:
    """Resumo em Markdown. Lê o hunting de forma defensiva: o bloco pode trazer
    'technique'/'queries' no topo (HuntResult.to_dict) ou apenas dentro de 'plan'."""
    lines = [
        "# Relatório sintético — pacote de análise ORI SIEM",
        f"Gerado em: {result['generated_at']}",
        "",
        "## Risco de entidades",
        "| Entidade | Score | Faixa | Sinais |",
        "|---|---|---|---|",
    ]
    for item in result["risk"][:10]:
        lines.append(f"| {item['entity']} | {item['score']} | {item['band']} | {item['signal_count']} |")

    lines += [
        "",
        "## Linha do tempo",
        f"- Entradas: {result['timeline']['entry_count']}",
        f"- Agrupamentos: {len(result['timeline']['clusters'])}",
        f"- Lacunas: {len(result['timeline']['gaps'])}",
        "",
        "## Hunting assistido",
    ]
    hunt = result.get("hunt", {})
    plan = hunt.get("plan", {}) or {}
    technique = hunt.get("technique") or plan.get("technique") or "n/d"
    plan_id = hunt.get("plan_id") or plan.get("plan_id") or "n/d"
    verdict = hunt.get("verdict") or "inconclusivo"
    lines.append(f"- Plano: {plan_id} · técnica {technique} · veredito {verdict}")
    queries = hunt.get("queries") or hunt.get("query_results") or []
    for query in queries:
        description = query.get("description", "")
        suffix = f": {description}" if description else ""
        lines.append(f"  - {query.get('query_id', '?')} ({query.get('dataset', '?')}){suffix}")
    return "\n".join(lines) + "\n"


def run_analysis(data_dir, out_dir=None, now=None) -> dict:
    data = Path(data_dir)
    out = Path(out_dir) if out_dir is not None else None
    clock = parse_ts(now) if now is not None else parse_ts(DEFAULT_NOW)

    entities = ori_io.load_entities(data)
    signals = ori_io.load_signals(data)
    events = ori_io.load_events(data)
    notes = ori_io.load_notes(data)
    relations = ori_io.load_relations(data)
    enrichers = _build_enrichers(data)

    engine = RiskEngine(config=RiskConfig(), entities=entities, relations=relations)
    assessments = engine.assess(signals, clock)

    records = []
    seen: set[str] = set()
    for assessment in assessments:
        if assessment.entity.key in seen:
            continue
        record = enrichers.enrich(assessment.entity, clock)
        if record is not None:
            records.append(record)
            seen.add(assessment.entity.key)

    hypothesis = Hypothesis(
        text="Falha de autenticação repetida seguida de acesso válido em host crítico",
        window_minutes=240,
    )
    planner = HuntPlanner()
    plan = planner.plan(hypothesis, plan_id="HP-001")
    hunt_result = HuntRunner(events).run(plan, clock)

    hunt_entries = [
        {
            "ts": iso(clock),
            "title": f"Caça {qr.query_id} ({qr.dataset}): {qr.matched} eventos, veredito {qr.verdict}",
            "entity_keys": (),
            "ref_id": qr.query_id,
            "detail": {"matched": qr.matched, "groups": qr.groups},
        }
        for qr in hunt_result.query_results
    ]

    builder = TimelineBuilder()
    timeline = builder.build(
        signals=signals, events=events, notes=notes, enrichments=records,
        hunt_results=hunt_entries, assessments=assessments, now=clock,
    )

    result = {
        "generated_at": iso(clock),
        "risk": [a.to_dict() for a in assessments],
        "timeline": timeline.to_dict(),
        "hunt": {**hunt_result.to_dict(), "plan": plan.to_dict()},
        "enrichment": [r.to_dict() for r in records],
    }

    if out is not None:
        out.mkdir(parents=True, exist_ok=True)
        (out / "risk.json").write_text(json.dumps(result["risk"], ensure_ascii=False, indent=2), encoding="utf-8")
        (out / "timeline.json").write_text(json.dumps(result["timeline"], ensure_ascii=False, indent=2), encoding="utf-8")
        (out / "hunt.json").write_text(json.dumps(result["hunt"], ensure_ascii=False, indent=2), encoding="utf-8")
        (out / "enrichment.json").write_text(json.dumps(result["enrichment"], ensure_ascii=False, indent=2), encoding="utf-8")
        (out / "risk.svg").write_text(risk_bars(assessments), encoding="utf-8")
        (out / "timeline.svg").write_text(timeline_swimlanes(timeline), encoding="utf-8")
        (out / "graph.svg").write_text(entity_graph(assessments, relations), encoding="utf-8")
        (out / "hunt.svg").write_text(hunt_matrix(plan, hunt_result), encoding="utf-8")
        (out / "timeline.txt").write_text(render_text(timeline), encoding="utf-8")
        (out / "relatorio.md").write_text(_markdown_summary(result), encoding="utf-8")

    return {
        "result": result,
        "assessments": assessments,
        "timeline": timeline,
        "plan": plan,
        "hunt": hunt_result,
        "records": records,
    }