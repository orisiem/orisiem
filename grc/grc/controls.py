"""grc/controls.py — controles internos, evidências com hash e testes de controle."""
import datetime
import hashlib
from pathlib import Path

from . import audit_trail, db, rbac
from .constants import (AUTOMATION, CONTROL_STATUS, CONTROL_TYPES, FREQUENCIES,
                        TEST_RESULTS, TEST_TYPES)
from .errors import NotFound, ValidationError


def _one(conn, table, tenant_id, row_id, label):
    row = conn.execute("SELECT * FROM {} WHERE id=? AND tenant_id=?".format(table),
                       (row_id, tenant_id)).fetchone()
    if not row:
        raise NotFound("{} '{}' não existe neste tenant.".format(label, row_id))
    return dict(row)


def create_control(conn, tenant_id, actor, role, code, title, owner, frequency,
                   control_type, automation, description="", status="nao_implementado",
                   note=None):
    rbac.require(role, "control.write")
    db.require_tenant(conn, tenant_id)
    if frequency not in FREQUENCIES:
        raise ValidationError("Periodicidade inválida.")
    if control_type not in CONTROL_TYPES:
        raise ValidationError("Tipo de controle inválido: use preventivo, detectivo ou corretivo.")
    if automation not in AUTOMATION:
        raise ValidationError("Automação inválida: use automatizado, manual ou hibrido.")
    if status not in CONTROL_STATUS:
        raise ValidationError("Status inválido.")
    if status == "nao_aplicavel" and not note:
        raise ValidationError("Status 'nao_aplicavel' exige justificativa.")
    cid = db.new_id("ctl")
    now = db.utc_now()
    with db.tx(conn):
        conn.execute(
            "INSERT INTO internal_controls (id, tenant_id, code, title, description, owner,"
            " frequency, control_type, automation, status, status_note, created_at, updated_at)"
            " VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (cid, tenant_id, code, title, description, owner, frequency, control_type,
             automation, status, note, now, now))
        audit_trail.record(conn, tenant_id, actor, role, "controle.criar", "internal_control",
                           cid, {"code": code, "status": status, "owner": owner})
    return cid


def set_control_status(conn, tenant_id, actor, role, control_id, status, note=None):
    rbac.require(role, "control.write")
    _one(conn, "internal_controls", tenant_id, control_id, "Controle")
    if status not in CONTROL_STATUS:
        raise ValidationError("Status inválido.")
    if status == "nao_aplicavel" and not note:
        raise ValidationError("Status 'nao_aplicavel' exige justificativa.")
    with db.tx(conn):
        conn.execute("UPDATE internal_controls SET status=?, status_note=?, updated_at=?"
                     " WHERE id=? AND tenant_id=?", (status, note, db.utc_now(), control_id, tenant_id))
        audit_trail.record(conn, tenant_id, actor, role, "controle.status", "internal_control",
                           control_id, {"status": status, "justificativa": note})
    return status


def list_controls(conn, tenant_id, role="leitor"):
    rbac.require(role, "control.read")
    rows = conn.execute("SELECT * FROM internal_controls WHERE tenant_id=? ORDER BY code",
                        (tenant_id,)).fetchall()
    return [dict(r) for r in rows]


def add_evidence(conn, tenant_id, actor, role, internal_control_id, title, reference,
                 content=None, file_path=None, valid_until=None, notes=None):
    """Registra evidência por referência com hash SHA-256 do conteúdo."""
    rbac.require(role, "evidence.write")
    db.require_tenant(conn, tenant_id)
    if internal_control_id:
        _one(conn, "internal_controls", tenant_id, internal_control_id, "Controle")
    if content is not None:
        data = content.encode("utf-8") if isinstance(content, str) else bytes(content)
    elif file_path:
        data = Path(file_path).read_bytes()
    else:
        raise ValidationError("Informe 'content' ou 'file_path' para calcular o hash SHA-256.")
    digest = hashlib.sha256(data).hexdigest()
    eid = db.new_id("evd")
    with db.tx(conn):
        conn.execute(
            "INSERT INTO evidence (id, tenant_id, internal_control_id, title, reference, sha256,"
            " collected_at, collected_by, valid_until, notes, created_at) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
            (eid, tenant_id, internal_control_id, title, reference, digest, db.utc_now(), actor,
             valid_until, notes, db.utc_now()))
        audit_trail.record(conn, tenant_id, actor, role, "evidencia.registrar", "evidence", eid,
                           {"controle": internal_control_id, "sha256": digest,
                            "validade": valid_until})
    return {"id": eid, "sha256": digest, "valid_until": valid_until, "reference": reference}


def verify_evidence(conn, tenant_id, evidence_id, content=None):
    row = _one(conn, "evidence", tenant_id, evidence_id, "Evidência")
    if content is None:
        return {"ok": True, "sha256": row["sha256"], "checked": False}
    data = content.encode("utf-8") if isinstance(content, str) else bytes(content)
    calc = hashlib.sha256(data).hexdigest()
    return {"ok": calc == row["sha256"], "sha256": row["sha256"], "calculado": calc,
            "checked": True}


def evidence_expiring(conn, tenant_id, days=30, today=None, role="leitor"):
    """Lembrete de renovação: evidências que vencem nos próximos N dias ou já vencidas.

    'today' aceita datetime.date, datetime.datetime, string ISO ou None.
    """
    rbac.require(role, "evidence.read")
    base = db.to_date(today)
    limit = (base + datetime.timedelta(days=days)).isoformat()
    rows = conn.execute(
        "SELECT * FROM evidence WHERE tenant_id=? AND valid_until IS NOT NULL AND valid_until<=?"
        " ORDER BY valid_until", (tenant_id, limit)).fetchall()
    today_s = base.isoformat()
    return [{"id": r["id"], "title": r["title"], "reference": r["reference"],
             "internal_control_id": r["internal_control_id"], "valid_until": r["valid_until"],
             "sha256": r["sha256"], "vencida": r["valid_until"] < today_s}
            for r in rows]


def record_test(conn, tenant_id, actor, role, internal_control_id, test_type, sample_size,
                sample_tested, deviations, result, notes="", program_id=None):
    rbac.require(role, "test.write")
    _one(conn, "internal_controls", tenant_id, internal_control_id, "Controle")
    if test_type not in TEST_TYPES:
        raise ValidationError("Tipo de teste inválido: use desenho ou eficacia_operacional.")
    if result not in TEST_RESULTS:
        raise ValidationError("Resultado inválido: use aprovado, reprovado ou parcial.")
    if sample_size < 1 or sample_tested < 1 or sample_tested > sample_size:
        raise ValidationError("Amostra inválida: sample_tested deve estar entre 1 e sample_size.")
    if deviations < 0 or deviations > sample_tested:
        raise ValidationError("Desvios não podem exceder o tamanho testado.")
    tid = db.new_id("tst")
    with db.tx(conn):
        conn.execute(
            "INSERT INTO control_tests (id, tenant_id, internal_control_id, program_id, test_type,"
            " sample_size, sample_tested, deviations, result, performed_by, performed_at, notes)"
            " VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
            (tid, tenant_id, internal_control_id, program_id, test_type, sample_size,
             sample_tested, deviations, result, actor, db.utc_now(), notes))
        audit_trail.record(conn, tenant_id, actor, role, "teste.registrar", "control_test", tid,
                           {"controle": internal_control_id, "tipo": test_type,
                            "amostra": sample_size, "resultado": result})
    return tid


def control_summary(conn, tenant_id, control_id, role="leitor"):
    rbac.require(role, "control.read")
    ctl = _one(conn, "internal_controls", tenant_id, control_id, "Controle")
    ev = conn.execute("SELECT id, title, reference, sha256, valid_until FROM evidence"
                      " WHERE tenant_id=? AND internal_control_id=? ORDER BY collected_at DESC",
                      (tenant_id, control_id)).fetchall()
    tests = conn.execute("SELECT * FROM control_tests WHERE tenant_id=? AND internal_control_id=?"
                         " ORDER BY performed_at DESC", (tenant_id, control_id)).fetchall()
    maps = conn.execute("SELECT m.catalog_code, f.code AS framework FROM control_mappings m"
                        " JOIN frameworks f ON f.id=m.framework_id"
                        " WHERE m.tenant_id=? AND m.internal_control_id=?",
                        (tenant_id, control_id)).fetchall()
    return {"control": ctl, "evidence": [dict(r) for r in ev], "tests": [dict(r) for r in tests],
            "frameworks": sorted({r["framework"] for r in maps}),
            "catalog_mappings": len(maps)}