"""grc/risks.py — registro de riscos, apetite, matriz 5x5 e vínculos."""
from . import audit_trail, db, rbac
from .constants import BANDS, SEVERITIES, TREATMENTS
from .errors import NotFound, ValidationError

DEFAULT_APPETITE = {"low_max": 4, "medium_max": 9, "high_max": 15,
                    "max_accepted_band": "moderado"}

# Aliases aceitos na entrada e normalizados para a nomenclatura interna das bandas.
BAND_ALIASES = {
    "baixo": "baixo", "low": "baixo",
    "moderado": "moderado", "medio": "moderado", "médio": "moderado", "medium": "moderado",
    "alto": "alto", "high": "alto",
    "critico": "critico", "crítico": "critico", "critical": "critico",
}


def normalize_band(value, label="Banda"):
    """Converte 'medio', 'médio', 'low', etc. para a banda canônica de BANDS."""
    if value is None:
        return None
    key = str(value).strip().lower()
    if key in BAND_ALIASES:
        return BAND_ALIASES[key]
    raise ValidationError("{} inválida: '{}'. Use {}.".format(
        label, value, ", ".join(BANDS)))


def _dimension(value, label):
    if not isinstance(value, int) or value < 1 or value > 5:
        raise ValidationError("{} deve ser inteiro de 1 a 5.".format(label))
    return value


def appetite(conn, tenant_id, role="leitor"):
    rbac.require(role, "risk.read")
    row = conn.execute("SELECT * FROM risk_appetite WHERE tenant_id=?", (tenant_id,)).fetchone()
    if not row:
        return dict(DEFAULT_APPETITE, tenant_id=tenant_id, origens="padrao")
    data = dict(row)
    data["max_accepted_band"] = BAND_ALIASES.get(
        str(data["max_accepted_band"]).strip().lower(), data["max_accepted_band"])
    data["origens"] = "configurado"
    return data


def configure_appetite(conn, tenant_id, actor, role, low_max, medium_max, high_max,
                       max_accepted_band="moderado"):
    rbac.require(role, "risk.write")
    db.require_tenant(conn, tenant_id)
    if not (0 < low_max < medium_max < high_max < 25):
        raise ValidationError(
            "Faixas de apetite devem ser crescentes, positivas e menores que 25.")
    band = normalize_band(max_accepted_band, "Banda máxima aceita")
    with db.tx(conn):
        conn.execute(
            "INSERT INTO risk_appetite (tenant_id, low_max, medium_max, high_max, max_accepted_band,"
            " updated_by, updated_at) VALUES (?,?,?,?,?,?,?)"
            " ON CONFLICT(tenant_id) DO UPDATE SET low_max=excluded.low_max,"
            " medium_max=excluded.medium_max, high_max=excluded.high_max,"
            " max_accepted_band=excluded.max_accepted_band, updated_by=excluded.updated_by,"
            " updated_at=excluded.updated_at",
            (tenant_id, low_max, medium_max, high_max, band, actor, db.utc_now()))
        audit_trail.record(conn, tenant_id, actor, role, "risco.apetite.configurar",
                           "risk_appetite", tenant_id,
                           {"low_max": low_max, "medium_max": medium_max, "high_max": high_max,
                            "banda_maxima": band})
    return appetite(conn, tenant_id, role)


def band_for(score, config):
    if score <= config["low_max"]:
        return "baixo"
    if score <= config["medium_max"]:
        return "moderado"
    if score <= config["high_max"]:
        return "alto"
    return "critico"


def create_risk(conn, tenant_id, actor, role, title, threat, vulnerability, likelihood, impact,
                owner, treatment=None, asset=None, process=None, treatment_justification="",
                accepted_until=None):
    rbac.require(role, "risk.write")
    db.require_tenant(conn, tenant_id)
    _dimension(likelihood, "Probabilidade")
    _dimension(impact, "Impacto")
    config = appetite(conn, tenant_id, role)
    score = likelihood * impact
    band = band_for(score, config)
    if treatment and treatment not in TREATMENTS:
        raise ValidationError("Tratamento inválido: use mitigar, aceitar, transferir ou evitar.")
    if treatment == "aceitar" and (not treatment_justification or not accepted_until):
        raise ValidationError("Aceitação de risco exige justificativa e prazo (accepted_until).")
    rid = db.new_id("rsk")
    n = conn.execute("SELECT COUNT(*) AS c FROM risks WHERE tenant_id=?", (tenant_id,)).fetchone()["c"]
    code = "RSK-{:04d}".format(n + 1)
    now = db.utc_now()
    with db.tx(conn):
        conn.execute(
            "INSERT INTO risks (id, tenant_id, code, title, asset, process, threat, vulnerability,"
            " likelihood, impact, inherent_score, inherent_band, treatment,"
            " treatment_justification, owner, accepted_until, status, created_by, created_at,"
            " updated_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (rid, tenant_id, code, title, asset, process, threat, vulnerability, likelihood,
             impact, score, band, treatment, treatment_justification, owner, accepted_until,
             "aberto", actor, now, now))
        audit_trail.record(conn, tenant_id, actor, role, "risco.criar", "risk", rid,
                           {"codigo": code, "inerente": score, "banda": band,
                            "tratamento": treatment})
    return {"id": rid, "code": code, "inherent_score": score, "inherent_band": band}


def set_treatment(conn, tenant_id, actor, role, risk_id, treatment, justification="",
                  accepted_until=None):
    rbac.require(role, "risk.write")
    row = conn.execute("SELECT * FROM risks WHERE id=? AND tenant_id=?",
                       (risk_id, tenant_id)).fetchone()
    if not row:
        raise NotFound("Risco não encontrado neste tenant.")
    if treatment not in TREATMENTS:
        raise ValidationError("Tratamento inválido.")
    if treatment == "aceitar" and (not justification or not accepted_until):
        raise ValidationError("Aceitação exige justificativa e prazo.")
    with db.tx(conn):
        conn.execute("UPDATE risks SET treatment=?, treatment_justification=?, accepted_until=?,"
                     " updated_at=? WHERE id=?",
                     (treatment, justification, accepted_until, db.utc_now(), risk_id))
        audit_trail.record(conn, tenant_id, actor, role, "risco.tratamento", "risk", risk_id,
                           {"tratamento": treatment, "aceite_ate": accepted_until})
    return treatment


def set_residual(conn, tenant_id, actor, role, risk_id, residual_likelihood, residual_impact):
    rbac.require(role, "risk.write")
    row = conn.execute("SELECT * FROM risks WHERE id=? AND tenant_id=?",
                       (risk_id, tenant_id)).fetchone()
    if not row:
        raise NotFound("Risco não encontrado neste tenant.")
    _dimension(residual_likelihood, "Probabilidade residual")
    _dimension(residual_impact, "Impacto residual")
    score = residual_likelihood * residual_impact
    if score > row["inherent_score"]:
        raise ValidationError("Risco residual não pode exceder o risco inerente.")
    config = appetite(conn, tenant_id, role)
    band = band_for(score, config)
    with db.tx(conn):
        conn.execute("UPDATE risks SET residual_likelihood=?, residual_impact=?, residual_score=?,"
                     " residual_band=?, updated_at=? WHERE id=?",
                     (residual_likelihood, residual_impact, score, band, db.utc_now(), risk_id))
        audit_trail.record(conn, tenant_id, actor, role, "risco.residual", "risk", risk_id,
                           {"residual": score, "banda": band})
    return {"residual_score": score, "residual_band": band}


def matrix(conn, tenant_id, role="leitor"):
    """Matriz de calor 5x5 (impacto x probabilidade) com contagem e códigos de risco."""
    rbac.require(role, "risk.read")
    config = appetite(conn, tenant_id, role)
    rows = conn.execute("SELECT code, title, likelihood, impact, inherent_score, residual_score"
                        " FROM risks WHERE tenant_id=? AND status<>'fechado'", (tenant_id,)).fetchall()
    grid = {}
    for r in rows:
        grid.setdefault((r["likelihood"], r["impact"]), []).append(
            {"code": r["code"], "title": r["title"], "score": r["inherent_score"],
             "residual_score": r["residual_score"]})
    cells = []
    for impact in range(5, 0, -1):
        line = []
        for likelihood in range(1, 6):
            score = likelihood * impact
            items = grid.get((likelihood, impact), [])
            line.append({"likelihood": likelihood, "impact": impact, "score": score,
                         "band": band_for(score, config), "count": len(items), "risks": items})
        cells.append({"impact": impact, "cells": line})
    return {"appetite": config, "grid": cells, "total": len(rows)}


def appetite_breaches(conn, tenant_id, role="leitor"):
    rbac.require(role, "risk.read")
    config = appetite(conn, tenant_id, role)
    limit = BANDS.index(config["max_accepted_band"])
    rows = conn.execute("SELECT * FROM risks WHERE tenant_id=? AND residual_band IS NOT NULL",
                        (tenant_id,)).fetchall()
    out = []
    for r in rows:
        band = BAND_ALIASES.get(str(r["residual_band"]).strip().lower(), r["residual_band"])
        if band in BANDS and BANDS.index(band) > limit:
            out.append({"id": r["id"], "code": r["code"], "title": r["title"],
                        "residual_score": r["residual_score"], "residual_band": band,
                        "acima_de": config["max_accepted_band"]})
    return out


def link_control(conn, tenant_id, actor, role, risk_id, internal_control_id):
    rbac.require(role, "risk.write")
    for table, rid, label in (("risks", risk_id, "Risco"),
                              ("internal_controls", internal_control_id, "Controle")):
        row = conn.execute("SELECT 1 FROM {} WHERE id=? AND tenant_id=?".format(table),
                           (rid, tenant_id)).fetchone()
        if not row:
            raise NotFound("{} não existe neste tenant.".format(label))
    with db.tx(conn):
        conn.execute("INSERT OR IGNORE INTO risk_controls (risk_id, internal_control_id)"
                     " VALUES (?,?)", (risk_id, internal_control_id))
        audit_trail.record(conn, tenant_id, actor, role, "risco.vincular.controle", "risk",
                           risk_id, {"controle": internal_control_id})


def link_finding(conn, tenant_id, actor, role, risk_id, finding_id):
    rbac.require(role, "risk.write")
    for table, rid, label in (("risks", risk_id, "Risco"),
                              ("audit_findings", finding_id, "Achado")):
        row = conn.execute("SELECT 1 FROM {} WHERE id=? AND tenant_id=?".format(table),
                           (rid, tenant_id)).fetchone()
        if not row:
            raise NotFound("{} não existe neste tenant.".format(label))
    with db.tx(conn):
        conn.execute("INSERT OR IGNORE INTO risk_findings (risk_id, finding_id) VALUES (?,?)",
                     (risk_id, finding_id))
        audit_trail.record(conn, tenant_id, actor, role, "risco.vincular.achado", "risk", risk_id,
                           {"achado": finding_id})


def create_asset(conn, tenant_id, actor, role, name, asset_type, criticality, owner=""):
    rbac.require(role, "asset.write")
    if criticality not in SEVERITIES:
        raise ValidationError("Criticidade inválida.")
    aid = db.new_id("ast")
    with db.tx(conn):
        conn.execute("INSERT INTO assets (id, tenant_id, name, asset_type, criticality, owner,"
                     " created_at) VALUES (?,?,?,?,?,?,?)",
                     (aid, tenant_id, name, asset_type, criticality, owner, db.utc_now()))
        audit_trail.record(conn, tenant_id, actor, role, "ativo.criar", "asset", aid,
                           {"nome": name, "criticidade": criticality})
    return aid


def link_asset(conn, tenant_id, actor, role, risk_id, asset_id):
    rbac.require(role, "risk.write")
    for table, rid, label in (("risks", risk_id, "Risco"), ("assets", asset_id, "Ativo")):
        row = conn.execute("SELECT 1 FROM {} WHERE id=? AND tenant_id=?".format(table),
                           (rid, tenant_id)).fetchone()
        if not row:
            raise NotFound("{} não existe neste tenant.".format(label))
    with db.tx(conn):
        conn.execute("INSERT OR IGNORE INTO risk_assets (risk_id, asset_id) VALUES (?,?)",
                     (risk_id, asset_id))
        audit_trail.record(conn, tenant_id, actor, role, "risco.vincular.ativo", "risk", risk_id,
                           {"ativo": asset_id})


def risk_links(conn, tenant_id, risk_id, role="leitor"):
    rbac.require(role, "risk.read")
    return {
        "risk_id": risk_id,
        "controls": [dict(r) for r in conn.execute(
            "SELECT ic.id, ic.code, ic.title, ic.status FROM risk_controls rc"
            " JOIN internal_controls ic ON ic.id = rc.internal_control_id"
            " WHERE rc.risk_id=?", (risk_id,)).fetchall()],
        "findings": [dict(r) for r in conn.execute(
            "SELECT f.id, f.code, f.title, f.severity, f.status FROM risk_findings rf"
            " JOIN audit_findings f ON f.id = rf.finding_id WHERE rf.risk_id=?",
            (risk_id,)).fetchall()],
        "assets": [dict(r) for r in conn.execute(
            "SELECT a.id, a.name, a.criticality FROM risk_assets ra"
            " JOIN assets a ON a.id = ra.asset_id WHERE ra.risk_id=?",
            (risk_id,)).fetchall()],
    }