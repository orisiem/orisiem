"""grc/policies.py — políticas, aceites, exceções, KRIs e painel de conformidade."""
import datetime
import hashlib
import json

from . import audit_trail, db, findings, frameworks, mapping, rbac
from .constants import KRI_DIRECTIONS
from .errors import NotFound, ValidationError


def create_policy(conn, tenant_id, actor, role, code, title, owner, content,
                  review_frequency_months=12, last_review=None, version="1.0"):
    rbac.require(role, "policy.write")
    db.require_tenant(conn, tenant_id)
    if review_frequency_months < 1:
        raise ValidationError("Frequência de revisão deve ser de ao menos 1 mês.")
    digest = hashlib.sha256(content.encode("utf-8")).hexdigest()
    base = db.to_date(last_review)
    next_review = (base + datetime.timedelta(days=30 * review_frequency_months)).isoformat()
    pid = db.new_id("pol")
    now = db.utc_now()
    with db.tx(conn):
        conn.execute(
            "INSERT INTO policies (id, tenant_id, code, title, version, owner, content,"
            " content_hash, review_frequency_months, last_review, next_review, status,"
            " created_at, updated_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (pid, tenant_id, code, title, version, owner, content, digest,
             review_frequency_months, base.isoformat(), next_review, "ativa", now, now))
        audit_trail.record(conn, tenant_id, actor, role, "politica.criar", "policy", pid,
                           {"codigo": code, "hash": digest, "proxima_revisao": next_review})
    return {"id": pid, "content_hash": digest, "next_review": next_review}


def record_acceptance(conn, tenant_id, actor, role, policy_id, employee, method="termo_eletronico"):
    rbac.require(role, "policy.accept")
    row = conn.execute("SELECT * FROM policies WHERE id=? AND tenant_id=?",
                       (policy_id, tenant_id)).fetchone()
    if not row:
        raise NotFound("Política não encontrada neste tenant.")
    if conn.execute("SELECT 1 FROM policy_acceptances WHERE policy_id=? AND employee=?",
                    (policy_id, employee)).fetchone():
        return None
    aid = db.new_id("acc")
    with db.tx(conn):
        conn.execute("INSERT INTO policy_acceptances (id, tenant_id, policy_id, employee,"
                     " accepted_at, method) VALUES (?,?,?,?,?,?)",
                     (aid, tenant_id, policy_id, employee, db.utc_now(), method))
        audit_trail.record(conn, tenant_id, actor, role, "politica.aceite", "policy", policy_id,
                           {"colaborador": employee, "metodo": method})
    return aid


def acceptance_stats(conn, tenant_id, role="leitor"):
    rbac.require(role, "policy.read")
    rows = conn.execute(
        "SELECT p.id, p.code, p.title, COUNT(a.id) AS aceites FROM policies p"
        " LEFT JOIN policy_acceptances a ON a.policy_id = p.id"
        " WHERE p.tenant_id=? GROUP BY p.id ORDER BY p.code", (tenant_id,)).fetchall()
    return [dict(r) for r in rows]


def policies_due_review(conn, tenant_id, today=None, role="leitor"):
    """Políticas com revisão vencida. 'today' aceita date, string ISO ou None."""
    rbac.require(role, "policy.read")
    base = db.iso_date(today)
    rows = conn.execute("SELECT id, code, title, next_review FROM policies WHERE tenant_id=?"
                        " AND status='ativa' AND next_review IS NOT NULL AND next_review<=?"
                        " ORDER BY next_review", (tenant_id, base)).fetchall()
    return [dict(r) for r in rows]


def create_exception(conn, tenant_id, actor, role, justification, approver, expires_at,
                     internal_control_id=None, framework_id=None, catalog_code=None):
    """Exceção de conformidade com justificativa, aprovador e vencimento."""
    rbac.require(role, "exception.write")
    db.require_tenant(conn, tenant_id)
    if not justification:
        raise ValidationError("Justifique a exceção de conformidade.")
    if not approver or approver == actor:
        raise ValidationError(
            "A exceção exige aprovador diferente de quem a registra (segregação de funções).")
    exp = db.to_date(expires_at)
    if exp <= datetime.date.today():
        raise ValidationError("O vencimento da exceção deve ser futuro.")
    n = conn.execute("SELECT COUNT(*) AS c FROM compliance_exceptions WHERE tenant_id=?",
                     (tenant_id,)).fetchone()["c"]
    code = "EXC-{:04d}".format(n + 1)
    eid = db.new_id("exc")
    with db.tx(conn):
        conn.execute(
            "INSERT INTO compliance_exceptions (id, tenant_id, code, internal_control_id,"
            " framework_id, catalog_code, justification, approver, approved_at, expires_at,"
            " status, created_by, created_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (eid, tenant_id, code, internal_control_id, framework_id, catalog_code, justification,
             approver, db.utc_now(), exp.isoformat(), "ativa", actor, db.utc_now()))
        audit_trail.record(conn, tenant_id, actor, role, "excecao.criar", "compliance_exception",
                           eid, {"codigo": code, "aprovador": approver,
                                 "vence": exp.isoformat()})
    return {"id": eid, "code": code, "expires_at": exp.isoformat()}


def sweep_expired_exceptions(conn, tenant_id, actor, role, today=None):
    """Exceção vencida vira achado de auditoria (não conformidade menor).

    'today' aceita datetime.date, string ISO ou None — normalizado por db.iso_date.
    """
    rbac.require(role, "finding.write")
    base = db.iso_date(today)
    rows = conn.execute(
        "SELECT * FROM compliance_exceptions WHERE tenant_id=? AND status='ativa'"
        " AND expires_at < ?", (tenant_id, base)).fetchall()
    created = []
    for r in rows:
        finding = findings.create_finding(
            conn, tenant_id, actor, role,
            title="Exceção de conformidade vencida: {}".format(r["code"]),
            category="nao_conformidade_menor", severity="alta",
            condition="A exceção {} venceu em {} sem renovação ou encerramento formal.".format(
                r["code"], r["expires_at"]),
            criteria="Política de gestão de exceções de conformidade.",
            root_cause="Ausência de revisão tempestiva da exceção antes do vencimento.",
            recommendation="Renovar a exceção com nova aprovação ou implementar o controle em prazo definido.",
            source="excecao_vencida", source_ref=r["code"],
            internal_control_id=r["internal_control_id"])
        with db.tx(conn):
            conn.execute("UPDATE compliance_exceptions SET status='vencida', finding_id=?"
                         " WHERE id=?", (finding["id"], r["id"]))
            audit_trail.record(conn, tenant_id, actor, role, "excecao.vencida",
                               "compliance_exception", r["id"], {"achado": finding["code"]})
        created.append({"exception": r["code"], "finding": finding["code"]})
    return {"expired": len(rows), "findings": created}


def list_exceptions(conn, tenant_id, role="leitor"):
    rbac.require(role, "exception.read")
    rows = conn.execute("SELECT * FROM compliance_exceptions WHERE tenant_id=? ORDER BY code",
                        (tenant_id,)).fetchall()
    return [dict(r) for r in rows]


def create_kri(conn, tenant_id, actor, role, code, name, metric, target, warn_threshold,
               crit_threshold, direction="maior_melhor", framework_id=None, unit="%", owner=""):
    rbac.require(role, "kri.write")
    if direction not in KRI_DIRECTIONS:
        raise ValidationError("Direção do KRI inválida.")
    kid = db.new_id("kri")
    with db.tx(conn):
        conn.execute(
            "INSERT INTO kris (id, tenant_id, code, name, framework_id, metric, unit, direction,"
            " target, warn_threshold, crit_threshold, status, owner) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (kid, tenant_id, code, name, framework_id, metric, unit, direction, target,
             warn_threshold, crit_threshold, "sem_dados", owner))
        audit_trail.record(conn, tenant_id, actor, role, "kri.criar", "kri", kid,
                           {"codigo": code, "meta": target})
    return kid


def _kri_status(row, value):
    """Faixas do KRI.

    'target' é a meta (atingida = ok). 'crit_threshold' é o piso/teto crítico: abaixo dele
    (maior_melhor) ou acima dele (menor_melhor) o indicador é crítico. Entre a meta e o
    limite crítico o indicador está em atenção. 'warn_threshold' delimita a sub-faixa de
    alerta antecipado dentro da zona de atenção e é apenas informado na trilha.
    """
    target = row["target"]
    crit = row["crit_threshold"]
    if row["direction"] == "maior_melhor":
        if target is not None and value >= target:
            return "ok"
        if crit is not None and value < crit:
            return "critico"
        return "atencao"
    if target is not None and value <= target:
        return "ok"
    if crit is not None and value > crit:
        return "critico"
    return "atencao"


def update_kri(conn, tenant_id, actor, role, kri_id, value, measured_at=None):
    rbac.require(role, "kri.write")
    row = conn.execute("SELECT * FROM kris WHERE id=? AND tenant_id=?",
                       (kri_id, tenant_id)).fetchone()
    if not row:
        raise NotFound("KRI não encontrado neste tenant.")
    status = _kri_status(row, value)
    warn_zone = None
    if row["warn_threshold"] is not None:
        warn_zone = (value < row["warn_threshold"] if row["direction"] == "maior_melhor"
                     else value > row["warn_threshold"])
    with db.tx(conn):
        conn.execute("UPDATE kris SET current_value=?, measured_at=?, status=? WHERE id=?",
                     (value, measured_at or db.utc_now(), status, kri_id))
        audit_trail.record(conn, tenant_id, actor, role, "kri.medir", "kri", kri_id,
                           {"valor": value, "status": status, "alerta_antecipado": warn_zone})
    return status


def compliance_dashboard(conn, tenant_id, role="leitor", period=None):
    """Esquema JSON do painel de GRC do console: por framework, tenant e período."""
    rbac.require(role, "dashboard.read")
    db.require_tenant(conn, tenant_id)
    today = db.iso_date(None)
    period = period or today[:7]

    cobertura = []
    for fw in frameworks.list_frameworks(conn, tenant_id):
        cov = mapping.coverage(conn, tenant_id, fw["id"], role=role)
        cobertura.append({"framework_id": fw["id"], "code": fw["code"], "name": fw["name"],
                          "total": cov["total"], "coverage_pct": cov["coverage_pct"],
                          "gaps": len(cov["gaps"]),
                          "por_tema": {k: v["coverage_pct"] for k, v in cov["by_theme"].items()}})

    def _count(sql, params):
        return conn.execute(sql, params).fetchone()["c"]

    findings_por_sev = {r["severity"]: r["c"] for r in conn.execute(
        "SELECT severity, COUNT(*) AS c FROM audit_findings WHERE tenant_id=? GROUP BY severity",
        (tenant_id,)).fetchall()}
    findings_por_cat = {r["category"]: r["c"] for r in conn.execute(
        "SELECT category, COUNT(*) AS c FROM audit_findings WHERE tenant_id=? GROUP BY category",
        (tenant_id,)).fetchall()}
    risco_bandas = {r["residual_band"] or r["inherent_band"]: r["c"] for r in conn.execute(
        "SELECT COALESCE(residual_band, inherent_band) AS residual_band, COUNT(*) AS c"
        " FROM risks WHERE tenant_id=? GROUP BY COALESCE(residual_band, inherent_band)",
        (tenant_id,)).fetchall()}
    kri_por_status = {r["status"]: r["c"] for r in conn.execute(
        "SELECT status, COUNT(*) AS c FROM kris WHERE tenant_id=? GROUP BY status",
        (tenant_id,)).fetchall()}
    aceites = conn.execute(
        "SELECT COUNT(*) AS c FROM policy_acceptances WHERE tenant_id=?", (tenant_id,)).fetchone()["c"]
    politicas = _count("SELECT COUNT(*) AS c FROM policies WHERE tenant_id=?", (tenant_id,))

    payload = {
        "tenant_id": tenant_id,
        "periodo": period,
        "gerado_em": db.utc_now(),
        "resumo": {
            "frameworks": len(cobertura),
            "achados_abertos": _count(
                "SELECT COUNT(*) AS c FROM audit_findings WHERE tenant_id=? AND status<>'encerrado'",
                (tenant_id,)),
            "planos_vencidos": _count(
                "SELECT COUNT(*) AS c FROM action_plans WHERE tenant_id=?"
                " AND status NOT IN ('concluido','cancelado') AND due_date < ?", (tenant_id, today)),
            "excecoes_vencidas": _count(
                "SELECT COUNT(*) AS c FROM compliance_exceptions WHERE tenant_id=? AND status='vencida'",
                (tenant_id,)),
            "evidencias_a_vencer": _count(
                "SELECT COUNT(*) AS c FROM evidence WHERE tenant_id=? AND valid_until IS NOT NULL"
                " AND valid_until BETWEEN ? AND ?",
                (tenant_id, today,
                 (db.to_date(today) + datetime.timedelta(days=30)).isoformat())),
            "politicas_revisao_pendente": _count(
                "SELECT COUNT(*) AS c FROM policies WHERE tenant_id=? AND next_review<=?",
                (tenant_id, today)),
            "programas_abertos": _count(
                "SELECT COUNT(*) AS c FROM audit_programs WHERE tenant_id=? AND status<>'encerrado'",
                (tenant_id,)),
        },
        "conformidade_por_framework": cobertura,
        "achados": {"por_severidade": findings_por_sev, "por_categoria": findings_por_cat},
        "riscos": {"por_banda": risco_bandas, "total": _count(
            "SELECT COUNT(*) AS c FROM risks WHERE tenant_id=?", (tenant_id,))},
        "kris": {"por_status": kri_por_status},
        "politicas": {"total": politicas, "aceites": aceites},
    }
    return payload


def save_snapshot(conn, tenant_id, actor, role, period=None):
    rbac.require(role, "snapshot.write")
    payload = compliance_dashboard(conn, tenant_id, role=role, period=period)
    text = json.dumps(payload, sort_keys=True, ensure_ascii=False)
    digest = hashlib.sha256(text.encode("utf-8")).hexdigest()
    sid = db.new_id("snp")
    with db.tx(conn):
        conn.execute("INSERT INTO compliance_snapshots (id, tenant_id, period, payload,"
                     " payload_hash, created_at) VALUES (?,?,?,?,?,?)",
                     (sid, tenant_id, payload["periodo"], text, digest, db.utc_now()))
        audit_trail.record(conn, tenant_id, actor, role, "conformidade.snapshot", "snapshot", sid,
                           {"periodo": payload["periodo"], "hash": digest})
    return {"id": sid, "hash": digest, "periodo": payload["periodo"]}