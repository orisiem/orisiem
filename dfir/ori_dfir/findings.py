# ori_dfir/findings.py
"""Achados e anotacoes: todo achado cita evidencia + artefato + timestamp."""
from __future__ import annotations

from .errors import NotFound, PermissionDenied, ValidationError
from .models import SEVERITIES
from .timeutil import parse_timestamp, utc_now


def create_finding(store, *, tenant_id, case_id, actor, title, severity, description, citations):
    store.authorize(case_id, actor, "finding.create")
    store.get_case(tenant_id, case_id)
    if severity not in SEVERITIES:
        raise ValidationError(f"severidade invalida: {severity}")
    if not title or not title.strip():
        raise ValidationError("achado exige titulo")
    if not description or not description.strip():
        raise ValidationError("achado exige descricao")
    if not citations:
        raise ValidationError("achado exige ao menos uma citacao de evidencia")

    normalized = []
    for c in citations:
        ev_id = (c or {}).get("evidence_id")
        if not ev_id:
            raise ValidationError("citacao sem evidence_id")
        # Evidencia inexistente (ou de outro caso) e erro de validacao da citacao.
        try:
            store.get_evidence(case_id, ev_id)
        except NotFound as exc:
            raise ValidationError(
                f"evidencia citada nao existe no caso {case_id}: {ev_id}"
            ) from exc
        event_id = c.get("event_id")
        artifact_id = c.get("artifact_id") or ""
        ts = c.get("timestamp_utc") or ""
        if event_id is not None:
            try:
                event = store.get_event(case_id, event_id)
            except NotFound as exc:
                raise ValidationError(
                    f"evento citado nao existe no caso {case_id}: {event_id}"
                ) from exc
            if event["evidence_id"] != ev_id:
                raise ValidationError(
                    f"evento {event_id} nao pertence a evidencia citada {ev_id}"
                )
            if not artifact_id:
                artifact_id = event["artifact_id"]
            if not ts:
                ts = event["timestamp_utc"]
        if ts:
            try:
                ts, _ = parse_timestamp(ts, 0)
            except ValueError as exc:
                raise ValidationError(f"timestamp invalido na citacao: {ts!r}") from exc
        normalized.append({
            "evidence_id": ev_id, "artifact_id": artifact_id, "event_id": event_id,
            "timestamp_utc": ts, "note": c.get("note") or "",
        })

    finding_id = store.insert_finding(case_id, title.strip(), severity, description.strip(), actor)
    for item in normalized:
        store.insert_citation(finding_id, item["evidence_id"], item["artifact_id"],
                              item["event_id"], item["timestamp_utc"], item["note"])
    store.record_audit(tenant_id, case_id, actor, "finding.create", "finding", finding_id,
                       {"severity": severity, "citations": len(normalized)})
    return store.get_finding(case_id, finding_id)


def review_finding(store, *, tenant_id, case_id, actor, finding_id, decision, note=""):
    store.authorize(case_id, actor, "finding.review")
    store.get_case(tenant_id, case_id)
    if decision not in ("accepted", "rejected"):
        raise ValidationError("decisao deve ser 'accepted' ou 'rejected'")
    finding = store.get_finding(case_id, finding_id)
    if finding["created_by"] == actor:
        raise PermissionDenied("segregacao de funcoes: o autor do achado nao pode revisa-lo")
    store.set_finding_review(finding_id, decision, actor, utc_now())
    store.record_audit(tenant_id, case_id, actor, "finding.review", "finding", finding_id,
                       {"decision": decision, "note": note or ""})
    return store.get_finding(case_id, finding_id)


def add_annotation(store, *, tenant_id, case_id, actor, text, evidence_id="", event_id=None):
    """Anotacao e nota de trabalho do caso.

    Permitida a qualquer membro do caso (inclusive somente leitura), desde que
    exista vinculo com o caso: a checagem usa a permissao 'case.read', presente
    em todos os papeis. Toda anotacao continua registrada na trilha de auditoria.
    """
    store.authorize(case_id, actor, "case.read")
    store.get_case(tenant_id, case_id)
    if not text or not text.strip():
        raise ValidationError("anotacao vazia")
    if evidence_id:
        try:
            store.get_evidence(case_id, evidence_id)
        except NotFound as exc:
            raise ValidationError(
                f"evidencia informada nao existe no caso {case_id}: {evidence_id}"
            ) from exc
    if event_id is not None:
        try:
            store.get_event(case_id, event_id)
        except NotFound as exc:
            raise ValidationError(
                f"evento informado nao existe no caso {case_id}: {event_id}"
            ) from exc
    annotation_id = store.insert_annotation(case_id, actor, text.strip(), evidence_id, event_id)
    store.record_audit(tenant_id, case_id, actor, "annotation.create", "annotation", annotation_id,
                       {"evidence_id": evidence_id or "", "event_id": event_id})
    return annotation_id