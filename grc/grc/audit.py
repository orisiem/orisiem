"""grc/audit.py — execução de auditoria: programa, cronograma, checklist, PBC e entrevistas."""
import json

from . import audit_trail, db, frameworks, rbac
from .constants import CHECKLIST_CONCLUSIONS, PBC_STATUS, PROGRAM_STATUS
from .errors import NotFound, SegregationError, ValidationError


def _program(conn, tenant_id, program_id):
    row = conn.execute("SELECT * FROM audit_programs WHERE id=? AND tenant_id=?",
                       (program_id, tenant_id)).fetchone()
    if not row:
        raise NotFound("Programa de auditoria não encontrado neste tenant.")
    return dict(row)


def create_program(conn, tenant_id, actor, role, name, scope, framework_ids, period_start,
                   period_end, lead, team=None, criteria=""):
    rbac.require(role, "audit.write")
    db.require_tenant(conn, tenant_id)
    if not framework_ids:
        raise ValidationError("Informe ao menos um framework no escopo.")
    for fid in framework_ids:
        frameworks.get_framework(conn, tenant_id, fid)
    if not lead:
        raise ValidationError("Informe o líder do programa de auditoria.")
    pid = db.new_id("aud")
    with db.tx(conn):
        conn.execute(
            "INSERT INTO audit_programs (id, tenant_id, name, scope, framework_ids, period_start,"
            " period_end, team, lead, criteria, status, created_by, created_at)"
            " VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (pid, tenant_id, name, scope, json.dumps(framework_ids), period_start, period_end,
             json.dumps(team or []), lead, criteria, "planejado", actor, db.utc_now()))
        audit_trail.record(conn, tenant_id, actor, role, "auditoria.programa.criar",
                           "audit_program", pid, {"nome": name, "frameworks": framework_ids,
                                                  "lider": lead})
    return pid


def add_schedule_item(conn, tenant_id, actor, role, program_id, activity, responsible,
                      planned_start, planned_end):
    rbac.require(role, "audit.write")
    _program(conn, tenant_id, program_id)
    if planned_end < planned_start:
        raise ValidationError("Fim do cronograma anterior ao início.")
    sid = db.new_id("sch")
    with db.tx(conn):
        conn.execute(
            "INSERT INTO audit_schedule (id, tenant_id, program_id, activity, responsible,"
            " planned_start, planned_end, status) VALUES (?,?,?,?,?,?,?,?)",
            (sid, tenant_id, program_id, activity, responsible, planned_start, planned_end,
             "planejado"))
        audit_trail.record(conn, tenant_id, actor, role, "auditoria.cronograma.criar",
                           "audit_schedule", sid, {"atividade": activity})
    return sid


def update_schedule_status(conn, tenant_id, actor, role, schedule_id, status):
    rbac.require(role, "audit.write")
    if status not in ("planejado", "em_andamento", "concluido", "atrasado"):
        raise ValidationError("Status de cronograma inválido.")
    row = conn.execute("SELECT * FROM audit_schedule WHERE id=? AND tenant_id=?",
                       (schedule_id, tenant_id)).fetchone()
    if not row:
        raise NotFound("Item de cronograma não encontrado.")
    with db.tx(conn):
        conn.execute("UPDATE audit_schedule SET status=? WHERE id=?", (status, schedule_id))
        audit_trail.record(conn, tenant_id, actor, role, "auditoria.cronograma.status",
                           "audit_schedule", schedule_id, {"status": status})


def generate_checklist(conn, tenant_id, actor, role, program_id):
    """Gera itens de checklist a partir dos controles dos frameworks no escopo."""
    rbac.require(role, "audit.write")
    prog = _program(conn, tenant_id, program_id)
    fw_ids = json.loads(prog["framework_ids"])
    created = 0
    item_no = conn.execute("SELECT COUNT(*) AS c FROM audit_checklist WHERE program_id=?",
                           (program_id,)).fetchone()["c"]
    with db.tx(conn):
        for fid in fw_ids:
            fw = frameworks.get_framework(conn, tenant_id, fid)
            for c in frameworks.catalog_controls(conn, fid):
                if conn.execute(
                        "SELECT 1 FROM audit_checklist WHERE program_id=? AND framework_id=?"
                        " AND catalog_code=?", (program_id, fid, c["code"])).fetchone():
                    continue
                linked = conn.execute(
                    "SELECT ic.id, ic.code FROM control_mappings m"
                    " JOIN internal_controls ic ON ic.id = m.internal_control_id"
                    " WHERE m.tenant_id=? AND m.framework_id=? AND m.catalog_code=?"
                    " ORDER BY ic.code", (tenant_id, fid, c["code"])).fetchall()
                item_no += 1
                question = ("Confirmar a implementação e a evidência do controle {} ({})"
                            " conforme o critério '{}'.").format(c["code"], c["title"], fw["name"])
                conn.execute(
                    "INSERT INTO audit_checklist (id, tenant_id, program_id, item_no, framework_id,"
                    " catalog_code, theme, question, internal_control_id, conclusion)"
                    " VALUES (?,?,?,?,?,?,?,?,?,?)",
                    (db.new_id("chk"), tenant_id, program_id, item_no, fid, c["code"],
                     c["theme"], question, linked[0]["id"] if linked else None, "nao_testado"))
                created += 1
        conn.execute("UPDATE audit_programs SET status='em_execucao' WHERE id=? AND status='planejado'",
                     (program_id,))
        audit_trail.record(conn, tenant_id, actor, role, "auditoria.checklist.gerar",
                           "audit_program", program_id, {"itens_criados": created})
    return {"program_id": program_id, "created": created}


def conclude_checklist_item(conn, tenant_id, actor, role, item_id, conclusion, evidence_ref=None,
                            notes=""):
    rbac.require(role, "audit.write")
    if conclusion not in CHECKLIST_CONCLUSIONS:
        raise ValidationError("Conclusão inválida.")
    row = conn.execute("SELECT * FROM audit_checklist WHERE id=? AND tenant_id=?",
                       (item_id, tenant_id)).fetchone()
    if not row:
        raise NotFound("Item de checklist não encontrado.")
    with db.tx(conn):
        conn.execute(
            "UPDATE audit_checklist SET conclusion=?, tested_by=?, tested_at=?, evidence_ref=?,"
            " notes=? WHERE id=?", (conclusion, actor, db.utc_now(), evidence_ref, notes, item_id))
        audit_trail.record(conn, tenant_id, actor, role, "auditoria.checklist.concluir",
                           "audit_checklist", item_id,
                           {"conclusao": conclusion, "evidencia": evidence_ref})
    return conclusion


def checklist(conn, tenant_id, program_id, role="leitor"):
    rbac.require(role, "audit.read")
    _program(conn, tenant_id, program_id)
    rows = conn.execute("SELECT * FROM audit_checklist WHERE tenant_id=? AND program_id=?"
                        " ORDER BY item_no", (tenant_id, program_id)).fetchall()
    return [dict(r) for r in rows]


def create_pbc(conn, tenant_id, actor, role, program_id, ref, description, due_date, owner,
               control_ref=None):
    """Requisição de evidência (PBC) com prazo e responsável."""
    rbac.require(role, "audit.write")
    _program(conn, tenant_id, program_id)
    rpid = db.new_id("pbc")
    with db.tx(conn):
        conn.execute(
            "INSERT INTO pbc_requests (id, tenant_id, program_id, ref, description, control_ref,"
            " due_date, owner, status, requested_by, requested_at) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
            (rpid, tenant_id, program_id, ref, description, control_ref, due_date, owner,
             "solicitada", actor, db.utc_now()))
        audit_trail.record(conn, tenant_id, actor, role, "auditoria.pbc.solicitar",
                           "pbc_request", rpid, {"ref": ref, "prazo": due_date, "responsavel": owner})
    return rpid


def submit_pbc(conn, tenant_id, actor, role, pbc_id, evidence_id=None, notes=""):
    rbac.require(role, "pbc.respond")
    row = conn.execute("SELECT * FROM pbc_requests WHERE id=? AND tenant_id=?",
                       (pbc_id, tenant_id)).fetchone()
    if not row:
        raise NotFound("Requisição PBC não encontrada.")
    if row["status"] in ("atendida", "recusada"):
        raise ValidationError("Requisição já encerrada.")
    with db.tx(conn):
        conn.execute("UPDATE pbc_requests SET status='atendida', submitted_at=?, evidence_id=?,"
                     " notes=? WHERE id=?", (db.utc_now(), evidence_id, notes, pbc_id))
        audit_trail.record(conn, tenant_id, actor, role, "auditoria.pbc.atender", "pbc_request",
                           pbc_id, {"evidencia": evidence_id})
    return "atendida"


def refuse_pbc(conn, tenant_id, actor, role, pbc_id, reason):
    rbac.require(role, "pbc.respond")
    if not reason:
        raise ValidationError("Informe o motivo da recusa.")
    row = conn.execute("SELECT * FROM pbc_requests WHERE id=? AND tenant_id=?",
                       (pbc_id, tenant_id)).fetchone()
    if not row:
        raise NotFound("Requisição PBC não encontrada.")
    with db.tx(conn):
        conn.execute("UPDATE pbc_requests SET status='recusada', notes=? WHERE id=?",
                     (reason, pbc_id))
        audit_trail.record(conn, tenant_id, actor, role, "auditoria.pbc.recusar", "pbc_request",
                           pbc_id, {"motivo": reason})
    return "recusada"


def register_interview(conn, tenant_id, actor, role, program_id, interviewee, interview_date,
                       topic="", notes="", interviewee_role=""):
    rbac.require(role, "audit.write")
    _program(conn, tenant_id, program_id)
    iid = db.new_id("itv")
    with db.tx(conn):
        conn.execute(
            "INSERT INTO audit_interviews (id, tenant_id, program_id, interviewee, role,"
            " interview_date, topic, notes, performed_by, created_at) VALUES (?,?,?,?,?,?,?,?,?,?)",
            (iid, tenant_id, program_id, interviewee, interviewee_role, interview_date, topic,
             notes, actor, db.utc_now()))
        audit_trail.record(conn, tenant_id, actor, role, "auditoria.entrevista.registrar",
                           "audit_interview", iid, {"entrevistado": interviewee, "tema": topic})
    return iid


def close_program(conn, tenant_id, actor, role, program_id):
    """Encerra o programa; exige PBC resolvidas, checklist concluído e achados com plano."""
    rbac.require(role, "audit.approve")
    prog = _program(conn, tenant_id, program_id)
    if prog["status"] == "encerrado":
        raise ValidationError("Programa já está encerrado.")
    if prog["lead"] == actor:
        raise SegregationError(
            "Segregação de funções: o líder do programa não pode encerrá-lo.")
    pend_pbc = conn.execute(
        "SELECT COUNT(*) AS c FROM pbc_requests WHERE program_id=? AND status IN ('solicitada','em_andamento')",
        (program_id,)).fetchone()["c"]
    if pend_pbc:
        raise ValidationError("Existem {} requisições PBC pendentes.".format(pend_pbc))
    pend_chk = conn.execute(
        "SELECT COUNT(*) AS c FROM audit_checklist WHERE program_id=? AND conclusion='nao_testado'",
        (program_id,)).fetchone()["c"]
    if pend_chk:
        raise ValidationError("Existem {} itens de checklist não testados.".format(pend_chk))
    sem_plano = conn.execute(
        "SELECT COUNT(*) AS c FROM audit_findings f WHERE f.program_id=? AND f.status<>'encerrado'"
        " AND NOT EXISTS (SELECT 1 FROM action_plans a WHERE a.finding_id = f.id)",
        (program_id,)).fetchone()["c"]
    if sem_plano:
        raise ValidationError("Existem {} achados sem plano de ação.".format(sem_plano))
    from . import reports
    report = reports.audit_report(conn, tenant_id, program_id, role=role)
    digest = reports.report_hash(report)
    now = db.utc_now()
    with db.tx(conn):
        conn.execute("UPDATE audit_programs SET status='encerrado', closed_at=?, closed_by=?,"
                     " report_hash=? WHERE id=?", (now, actor, digest, program_id))
        audit_trail.record(conn, tenant_id, actor, role, "auditoria.programa.encerrar",
                           "audit_program", program_id, {"hash_relatorio": digest})
    return {"program_id": program_id, "status": "encerrado", "report_hash": digest}


def program_detail(conn, tenant_id, program_id, role="leitor"):
    rbac.require(role, "audit.read")
    prog = _program(conn, tenant_id, program_id)
    prog["framework_ids"] = json.loads(prog["framework_ids"])
    prog["team"] = json.loads(prog["team"] or "[]")
    prog["schedule"] = [dict(r) for r in conn.execute(
        "SELECT * FROM audit_schedule WHERE program_id=? ORDER BY planned_start",
        (program_id,)).fetchall()]
    prog["pbc"] = [dict(r) for r in conn.execute(
        "SELECT * FROM pbc_requests WHERE program_id=? ORDER BY ref", (program_id,)).fetchall()]
    prog["interviews"] = [dict(r) for r in conn.execute(
        "SELECT * FROM audit_interviews WHERE program_id=? ORDER BY interview_date",
        (program_id,)).fetchall()]
    prog["checklist_resumo"] = {r["conclusion"]: r["c"] for r in conn.execute(
        "SELECT conclusion, COUNT(*) AS c FROM audit_checklist WHERE program_id=?"
        " GROUP BY conclusion", (program_id,)).fetchall()}
    return prog