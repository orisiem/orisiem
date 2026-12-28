"""grc/siem_bridge.py — integração SIEM: alertas, vulnerabilidades e DFIR viram achados."""
import json

from . import audit_trail, db, findings, rbac
from .constants import SEVERITIES, SIEM_SOURCES
from .errors import ValidationError

CATEGORY_BY_SEVERITY = {
    "critica": "nao_conformidade_maior",
    "alta": "nao_conformidade_maior",
    "media": "nao_conformidade_menor",
    "baixa": "observacao",
}


def ingest_event(conn, tenant_id, actor, role, source, external_ref, title, severity,
                 payload=None, control_id=None):
    """Ingere evento do SIEM (scanner de vulnerabilidades, DFIR ou alerta) e gera achado."""
    rbac.require(role, "siem.ingest")
    db.require_tenant(conn, tenant_id)
    if source not in SIEM_SOURCES:
        raise ValidationError("Origem SIEM inválida: use {}.".format(", ".join(SIEM_SOURCES)))
    if severity not in SEVERITIES:
        raise ValidationError("Severidade inválida.")
    existing = conn.execute(
        "SELECT id, finding_id FROM siem_events WHERE tenant_id=? AND source=? AND external_ref=?",
        (tenant_id, source, external_ref)).fetchone()
    if existing:
        return {"event_id": existing["id"], "finding_id": existing["finding_id"],
                "duplicate": True}
    finding = findings.create_finding(
        conn, tenant_id, actor, role,
        title=title, category=CATEGORY_BY_SEVERITY[severity], severity=severity,
        condition="Evento da origem '{}' com referência {}: {}".format(source, external_ref, title),
        criteria="Controle interno vinculado ao alerta do SIEM.",
        root_cause="A ser determinado na análise do incidente.",
        recommendation="Analisar o evento, tratar a causa e registrar evidência de correção.",
        source=source, source_ref=external_ref, internal_control_id=control_id)
    eid = db.new_id("evt")
    with db.tx(conn):
        conn.execute(
            "INSERT INTO siem_events (id, tenant_id, source, external_ref, title, severity,"
            " payload, received_at, finding_id) VALUES (?,?,?,?,?,?,?,?,?)",
            (eid, tenant_id, source, external_ref, title, severity,
             json.dumps(payload or {}, ensure_ascii=False), db.utc_now(), finding["id"]))
        audit_trail.record(conn, tenant_id, actor, role, "siem.evento.ingerir", "siem_event", eid,
                           {"origem": source, "referencia": external_ref,
                            "achado": finding["code"], "severidade": severity})
    return {"event_id": eid, "finding_id": finding["id"], "finding_code": finding["code"],
            "duplicate": False}


def events(conn, tenant_id, role="leitor"):
    rbac.require(role, "finding.read")
    rows = conn.execute("SELECT * FROM siem_events WHERE tenant_id=? ORDER BY received_at DESC",
                        (tenant_id,)).fetchall()
    return [dict(r) for r in rows]