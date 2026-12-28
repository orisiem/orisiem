# ori_dfir/parsers/__init__.py
from __future__ import annotations

from ..errors import IntegrityError, ValidationError
from .base import BaseParser, ParseContext, ParseResult
from .bodyfile import BodyfileParser
from .structured import StructuredArtifactParser
from .textlogs import TextLogParser

REGISTRY = {
    "textlog": TextLogParser,
    "syslog": TextLogParser,
    "structured": StructuredArtifactParser,
    "bodyfile": BodyfileParser,
}


def register_parser(slug: str, parser_cls):
    """Extensao de parsers pelo cliente do ORI (sem tocar no nucleo)."""
    REGISTRY[slug] = parser_cls


def parse_evidence(store, *, tenant_id, case_id, actor, evidence_id, parser_kind,
                   tz_offset_minutes=0, default_year=None, options=None,
                   dedupe=True) -> dict:
    """Executa o parser sobre uma evidencia do caso e grava artefato + eventos normalizados."""
    from ..evidence import hash_file  # import tardio evita ciclo

    store.authorize(case_id, actor, "parse.run")
    store.get_case(tenant_id, case_id)
    ev = store.get_evidence(case_id, evidence_id)
    parser_cls = REGISTRY.get(parser_kind)
    if parser_cls is None:
        raise ValidationError(f"parser desconhecido: {parser_kind}")

    observed, _ = hash_file(ev["storage_path"])
    if observed != ev["sha256"]:
        store.append_custody(
            evidence_id, "analyze_blocked_integrity", actor,
            reason="hash divergente antes do parsing", hash_observed=observed,
        )
        store.record_audit(tenant_id, case_id, actor, "parse.blocked", "evidence", evidence_id,
                           {"result": "integrity_mismatch"})
        raise IntegrityError(f"parsing bloqueado: hash divergente na evidencia {evidence_id}")

    artifact_id = store.next_artifact_id(case_id)
    opts = dict(options or {})
    ctx = ParseContext(
        evidence_id=evidence_id, artifact_id=artifact_id, source_type=ev["source_type"],
        tz_offset_minutes=int(tz_offset_minutes or 0), default_year=default_year,
        entity=opts.get("entity", ""), options=opts,
    )
    result = parser_cls().parse(ev["storage_path"], ctx)
    inserted, duplicated = store.insert_events(case_id, evidence_id, artifact_id, result.events, dedupe=dedupe)
    store.insert_artifact(
        artifact_id=artifact_id, case_id=case_id, evidence_id=evidence_id, parser=parser_kind,
        source_name=ev["label"], lines_processed=result.lines_processed, event_count=inserted,
        duplicate_count=duplicated, error_count=len(result.errors),
        meta={"tz_offset_minutes": ctx.tz_offset_minutes, "default_year": default_year,
              "options": opts, "errors_sample": result.errors[:20]},
        actor=actor,
    )
    store.append_custody(
        evidence_id, "analyzed", actor, reason=f"parser={parser_kind}",
        note=f"artefato={artifact_id}; eventos={inserted}; duplicados={duplicated}; erros={len(result.errors)}",
    )
    store.record_audit(tenant_id, case_id, actor, "parse.run", "artifact", artifact_id,
                       {"parser": parser_kind, "inserted": inserted, "duplicated": duplicated})
    return {
        "artifact_id": artifact_id,
        "parser": parser_kind,
        "lines_processed": result.lines_processed,
        "events_inserted": inserted,
        "events_duplicated": duplicated,
        "errors": result.errors[:50],
        "error_count": len(result.errors),
    }