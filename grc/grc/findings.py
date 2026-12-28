"""grc/findings.py — achados de auditoria, planos de ação, follow-up e segregação de funções."""
from . import audit_trail, db, rbac
from .constants import (ACTION_STATUS, FINDING_CATEGORIES, FINDING_SOURCES, FINDING_STATUS,
                        FOLLOWUP_STATUS, SEVERITIES)
from .errors import NotFound, SegregationError, ValidationError


def _finding(conn, tenant_id, finding_id):
    row = conn.execute("SELECT * FROM audit_findings WHERE id=? AND tenant_id=?",
                       (finding_id, tenant_id)).fetchone()
    if not row:
        raise NotFound("Achado '{}' não existe neste tenant.".format(finding_id))
    return dict(row)


def _next_code(conn, tenant_id, prefix):
    n = conn.execute("SELECT COUNT(*) AS c FROM audit_findings WHERE tenant_id=?",
                     (tenant_id,)).fetchone()["c"]
    return "{}-{:04d}".format(prefix, n + 1)


def create_finding(conn, tenant_id, actor, role, title, category, severity, condition,
                   criteria="", root_cause="", recommendation="", program_id=None,
                   source="auditoria", source_ref=None, internal_control_id=None,
                   checklist_item_id=None):
    rbac.require(role, "finding.write")
    db.require_tenant(conn, tenant_id)
    if category not in FINDING_CATEGORIES:
        raise ValidationError("Categoria de achado inválida.")
    if severity not in SEVERITIES:
        raise ValidationError("Severidade inválida.")
    if source not in FINDING_SOURCES:
        raise ValidationError("Origem de achado inválida.")
    if not condition:
        raise ValidationError("Descreva a condição observada no achado.")
    fid = db.new_id("find")
    code = _next_code(conn, tenant_id, "ACH")
    with db.tx(conn):
        conn.execute(
            "INSERT INTO audit_findings (id, tenant_id, program_id, code, title, category,"
            " severity, condition, criteria, root_cause, recommendation, source, source_ref,"
            " internal_control_id, checklist_item_id, status, created_by, created_at)"
            " VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (fid, tenant_id, program_id, code, title, category, severity, condition, criteria,
             root_cause, recommendation, source, source_ref, internal_control_id,
             checklist_item_id, "aberto", actor, db.utc_now()))
        audit_trail.record(conn, tenant_id, actor, role, "achado.criar", "audit_finding", fid,
                           {"codigo": code, "categoria": category, "severidade": severity,
                            "origem": source})
    return {"id": fid, "code": code}


def approve_finding(conn, tenant_id, actor, role, finding_id):
    """Aprova o achado. O aprovador não pode ser quem o criou (segregação de funções)."""
    rbac.require(role, "finding.approve")
    f = _finding(conn, tenant_id, finding_id)
    if f["created_by"] == actor:
        raise SegregationError(
            "Segregação de funções: quem registrou o achado não pode aprová-lo.")
    if f["status"] != "aberto":
        raise ValidationError("Achado já aprovado ou encerrado.")
    with db.tx(conn):
        conn.execute("UPDATE audit_findings SET status='em_tratamento', approved_by=?,"
                     " approved_at=? WHERE id=?", (actor, db.utc_now(), finding_id))
        audit_trail.record(conn, tenant_id, actor, role, "achado.aprovar", "audit_finding",
                           finding_id, {"aprovador": actor})
    return "em_tratamento"


def create_action_plan(conn, tenant_id, actor, role, finding_id, action, responsible, due_date):
    rbac.require(role, "action.write")
    f = _finding(conn, tenant_id, finding_id)
    if f["status"] in ("encerrado",):
        raise ValidationError("Achado encerrado não recebe novo plano de ação.")
    aid = db.new_id("act")
    with db.tx(conn):
        conn.execute(
            "INSERT INTO action_plans (id, tenant_id, finding_id, action, responsible, due_date,"
            " status, progress, created_by, created_at) VALUES (?,?,?,?,?,?,?,?,?,?)",
            (aid, tenant_id, finding_id, action, responsible, due_date, "nao_iniciado", 0,
             actor, db.utc_now()))
        audit_trail.record(conn, tenant_id, actor, role, "acao.criar", "action_plan", aid,
                           {"achado": f["code"], "responsavel": responsible, "prazo": due_date})
    return {"id": aid, "finding_id": finding_id, "status": "nao_iniciado"}


def update_action_plan(conn, tenant_id, actor, role, action_plan_id, status, progress):
    rbac.require(role, "action.write")
    if status not in ACTION_STATUS:
        raise ValidationError("Status de plano de ação inválido.")
    if progress < 0 or progress > 100:
        raise ValidationError("Progresso deve estar entre 0 e 100.")
    row = conn.execute("SELECT * FROM action_plans WHERE id=? AND tenant_id=?",
                       (action_plan_id, tenant_id)).fetchone()
    if not row:
        raise NotFound("Plano de ação não encontrado.")
    completed = db.utc_now() if status == "concluido" else row["completed_at"]
    with db.tx(conn):
        conn.execute("UPDATE action_plans SET status=?, progress=?, completed_at=? WHERE id=?",
                     (status, progress, completed, action_plan_id))
        audit_trail.record(conn, tenant_id, actor, role, "acao.atualizar", "action_plan",
                           action_plan_id, {"status": status, "progresso": progress})
    return status


def register_follow_up(conn, tenant_id, actor, role, finding_id, action_plan_id, follow_date,
                       status, effectiveness="", notes=""):
    """Follow-up do achado. Quem verifica não pode ser o responsável pelo plano."""
    rbac.require(role, "audit.write")
    if status not in FOLLOWUP_STATUS:
        raise ValidationError("Status de follow-up inválido.")
    plan = conn.execute("SELECT * FROM action_plans WHERE id=? AND tenant_id=?",
                        (action_plan_id, tenant_id)).fetchone()
    if not plan:
        raise NotFound("Plano de ação não encontrado.")
    if plan["finding_id"] != finding_id:
        raise ValidationError("Plano de ação não pertence ao achado informado.")
    if plan["responsible"] == actor:
        raise SegregationError(
            "Segregação de funções: o responsável pelo plano não pode verificar o follow-up.")
    uid = db.new_id("fu")
    with db.tx(conn):
        conn.execute(
            "INSERT INTO follow_ups (id, tenant_id, finding_id, action_plan_id, follow_date,"
            " status, effectiveness, notes, verified_by, created_at) VALUES (?,?,?,?,?,?,?,?,?,?)",
            (uid, tenant_id, finding_id, action_plan_id, follow_date, status, effectiveness,
             notes, actor, db.utc_now()))
        audit_trail.record(conn, tenant_id, actor, role, "followup.registrar", "follow_up", uid,
                           {"achado": finding_id, "status": status,
                            "eficacia": effectiveness})
    return uid


def close_finding(conn, tenant_id, actor, role, finding_id):
    rbac.require(role, "finding.approve")
    f = _finding(conn, tenant_id, finding_id)
    if f["created_by"] == actor:
        raise SegregationError("Quem registrou o achado não pode encerrá-lo.")
    last = conn.execute(
        "SELECT * FROM follow_ups WHERE tenant_id=? AND finding_id=? ORDER BY created_at DESC,"
        " rowid DESC LIMIT 1", (tenant_id, finding_id)).fetchone()
    if not last or last["status"] != "concluido":
        raise ValidationError("Só é possível encerrar o achado após follow-up concluído.")
    with db.tx(conn):
        conn.execute("UPDATE audit_findings SET status='encerrado', closed_at=? WHERE id=?",
                     (db.utc_now(), finding_id))
        audit_trail.record(conn, tenant_id, actor, role, "achado.encerrar", "audit_finding",
                           finding_id, {"verificado_por": last["verified_by"]})
    return "encerrado"


def list_findings(conn, tenant_id, program_id=None, role="leitor"):
    rbac.require(role, "finding.read")
    sql = "SELECT * FROM audit_findings WHERE tenant_id=?"
    params = [tenant_id]
    if program_id:
        sql += " AND program_id=?"
        params.append(program_id)
    sql += " ORDER BY code"
    return [dict(r) for r in conn.execute(sql, params).fetchall()]


def overdue_action_plans(conn, tenant_id, today, role="leitor"):
    rbac.require(role, "action.read")
    rows = conn.execute(
        "SELECT a.*, f.code AS finding_code FROM action_plans a"
        " JOIN audit_findings f ON f.id = a.finding_id"
        " WHERE a.tenant_id=? AND a.status NOT IN ('concluido','cancelado') AND a.due_date < ?"
        " ORDER BY a.due_date", (tenant_id, today)).fetchall()
    return [dict(r) for r in rows]