"""grc/mapping.py — mapeamento cruzado de controles internos e cobertura por framework."""
import json
from pathlib import Path

from . import audit_trail, db, frameworks, rbac
from .constants import EQUIVALENCE
from .errors import NotFound, ValidationError

CROSSWALK_FILE = frameworks.CATALOG_DIR / "crosswalk.json"
STATUS_RANK = {"implementado": 4, "parcial": 3, "nao_implementado": 2, "nao_aplicavel": 1}


def load_crosswalk():
    if not CROSSWALK_FILE.exists():
        return {}
    return json.loads(CROSSWALK_FILE.read_text(encoding="utf-8")).get("groups", {})


def _control(conn, tenant_id, control_id):
    row = conn.execute("SELECT * FROM internal_controls WHERE id=? AND tenant_id=?",
                       (control_id, tenant_id)).fetchone()
    if not row:
        raise NotFound("Controle interno '{}' não existe neste tenant.".format(control_id))
    return dict(row)


def map_control(conn, tenant_id, actor, role, internal_control_id, framework_id,
                catalog_code, equivalence="total", rationale=""):
    """Mapeia um controle interno a um controle de catálogo de um framework."""
    rbac.require(role, "mapping.write")
    db.require_tenant(conn, tenant_id)
    _control(conn, tenant_id, internal_control_id)
    fw = frameworks.get_framework(conn, tenant_id, framework_id)
    if equivalence not in EQUIVALENCE:
        raise ValidationError("Equivalência inválida. Use: {}.".format(", ".join(EQUIVALENCE)))
    exists = conn.execute(
        "SELECT 1 FROM catalog_controls WHERE framework_id=? AND code=?",
        (framework_id, catalog_code)).fetchone()
    if not exists:
        raise ValidationError("Controle '{}' não existe no catálogo de '{}'.".format(
            catalog_code, fw["name"]))
    dup = conn.execute(
        "SELECT 1 FROM control_mappings WHERE internal_control_id=? AND framework_id=?"
        " AND catalog_code=?", (internal_control_id, framework_id, catalog_code)).fetchone()
    if dup:
        return None
    mid = db.new_id("map")
    with db.tx(conn):
        conn.execute(
            "INSERT INTO control_mappings (id, tenant_id, internal_control_id, framework_id,"
            " catalog_code, equivalence, rationale, created_by, created_at) VALUES (?,?,?,?,?,?,?,?,?)",
            (mid, tenant_id, internal_control_id, framework_id, catalog_code, equivalence,
             rationale, actor, db.utc_now()))
        audit_trail.record(conn, tenant_id, actor, role, "mapping.criar", "control_mapping", mid,
                           {"controle": internal_control_id, "framework": fw["code"],
                            "catalogo": catalog_code, "equivalencia": equivalence})
    return mid


def unmap_control(conn, tenant_id, actor, role, mapping_id):
    rbac.require(role, "mapping.write")
    row = conn.execute("SELECT * FROM control_mappings WHERE id=? AND tenant_id=?",
                       (mapping_id, tenant_id)).fetchone()
    if not row:
        raise NotFound("Mapeamento não encontrado.")
    with db.tx(conn):
        conn.execute("DELETE FROM control_mappings WHERE id=?", (mapping_id,))
        audit_trail.record(conn, tenant_id, actor, role, "mapping.remover", "control_mapping",
                           mapping_id, {"catalogo": row["catalog_code"]})


def mappings_of_control(conn, tenant_id, internal_control_id, role="leitor"):
    """Uma evidência/controle interno atende a N controles de N frameworks."""
    rbac.require(role, "mapping.read")
    rows = conn.execute(
        "SELECT m.id, m.catalog_code, m.equivalence, m.rationale, f.id AS framework_id,"
        " f.code AS framework_code, f.name AS framework_name, c.title, c.theme"
        " FROM control_mappings m JOIN frameworks f ON f.id = m.framework_id"
        " LEFT JOIN catalog_controls c ON c.framework_id = m.framework_id"
        " AND c.code = m.catalog_code"
        " WHERE m.tenant_id=? AND m.internal_control_id=? ORDER BY f.code, m.catalog_code",
        (tenant_id, internal_control_id)).fetchall()
    out = [dict(r) for r in rows]
    return {"internal_control_id": internal_control_id, "total": len(out),
            "frameworks": sorted({r["framework_code"] for r in out}), "mappings": out}


def apply_crosswalk(conn, tenant_id, actor, role, internal_control_id, group,
                    equivalence="total"):
    """Aplica um grupo de equivalência pré-definido: 1 controle -> N frameworks."""
    rbac.require(role, "mapping.write")
    groups = load_crosswalk()
    if group not in groups:
        raise ValidationError("Grupo de equivalência '{}' não existe.".format(group))
    _control(conn, tenant_id, internal_control_id)
    created = []
    for fw_code, cat_code in groups[group]:
        fid = "fw_{}".format(fw_code)
        if not conn.execute("SELECT 1 FROM frameworks WHERE id=?", (fid,)).fetchone():
            continue
        if not conn.execute("SELECT 1 FROM catalog_controls WHERE framework_id=? AND code=?",
                            (fid, cat_code)).fetchone():
            continue
        mid = map_control(conn, tenant_id, actor, role, internal_control_id, fid, cat_code,
                          equivalence, rationale="grupo de equivalência: {}".format(group))
        if mid:
            created.append({"mapping_id": mid, "framework": fw_code, "catalogo": cat_code})
    return {"group": group, "created": created, "total": len(created)}


def coverage(conn, tenant_id, framework_id, role="leitor"):
    """Cobertura do framework: % implementado, lacunas e detalhe por tema."""
    rbac.require(role, "mapping.read")
    db.require_tenant(conn, tenant_id)
    fw = frameworks.get_framework(conn, tenant_id, framework_id)
    catalog = frameworks.catalog_controls(conn, framework_id)
    rows = conn.execute(
        "SELECT m.catalog_code, ic.id, ic.code, ic.status, ic.title"
        " FROM control_mappings m JOIN internal_controls ic ON ic.id = m.internal_control_id"
        " WHERE m.tenant_id=? AND m.framework_id=?", (tenant_id, framework_id)).fetchall()
    by_code = {}
    for r in rows:
        by_code.setdefault(r["catalog_code"], []).append(dict(r))

    counts = {"implementado": 0, "parcial": 0, "nao_implementado": 0, "nao_aplicavel": 0}
    gaps, detail = [], []
    themes = {}
    for c in catalog:
        linked = by_code.get(c["code"], [])
        if not linked:
            status = "nao_implementado"
        else:
            status = max((r["status"] for r in linked), key=lambda s: STATUS_RANK.get(s, 0))
        counts[status] += 1
        detail.append({"code": c["code"], "theme": c["theme"], "title": c["title"],
                       "status": status, "unmapped": not linked,
                       "mapped_controls": [{"id": r["id"], "code": r["code"],
                                            "status": r["status"]} for r in linked]})
        if status == "nao_implementado":
            gaps.append({"code": c["code"], "theme": c["theme"], "title": c["title"],
                         "unmapped": not linked})
        t = themes.setdefault(c["theme"] or "Geral",
                              {"total": 0, "implementado": 0, "parcial": 0,
                               "nao_implementado": 0, "nao_aplicavel": 0})
        t["total"] += 1
        t[status] += 1

    for t in themes.values():
        applicable = t["total"] - t["nao_aplicavel"]
        t["coverage_pct"] = round(100.0 * (t["implementado"] + 0.5 * t["parcial"]) / applicable, 1) \
            if applicable else 0.0

    total = len(catalog)
    applicable = total - counts["nao_aplicavel"]
    pct = round(100.0 * (counts["implementado"] + 0.5 * counts["parcial"]) / applicable, 1) \
        if applicable else 0.0
    return {"framework": {"id": fw["id"], "code": fw["code"], "name": fw["name"]},
            "total": total, "applicable": applicable, "coverage_pct": pct,
            "counts": counts, "gaps": gaps, "by_theme": themes, "controls": detail}