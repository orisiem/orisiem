"""grc/frameworks.py — catálogo de frameworks, normas e leis."""
import json
from pathlib import Path

from . import db, rbac
from .errors import NotFound, ValidationError

CATALOG_DIR = Path(__file__).with_name("catalog")


def load_catalogs(path=None):
    """Lê todos os arquivos de catálogo e devolve {code: definicao}."""
    base = Path(path or CATALOG_DIR)
    catalogs = {}
    for file in sorted(base.glob("*.json")):
        data = json.loads(file.read_text(encoding="utf-8"))
        if isinstance(data, dict) and isinstance(data.get("frameworks"), list):
            items = data["frameworks"]
        elif isinstance(data, dict) and ("controls" in data or "mirror" in data or data.get("guidance")):
            items = [data]
        else:
            continue
        for item in items:
            if item.get("code"):
                catalogs[item["code"]] = item
    return catalogs


def expand_controls(item):
    """Achata controles e salvaguardas em registros code/theme/title/objective."""
    fields = item.get("control_fields") or ["code", "theme", "title", "objective"]
    sfields = item.get("safeguard_fields") or ["code", "title", "objective"]
    out = []
    for row in item.get("controls", []):
        if isinstance(row, dict):
            base = {"code": str(row["code"]), "theme": row.get("theme") or "Geral",
                    "title": row["title"], "objective": row.get("objective", "")}
            safeguards = row.get("safeguards", [])
        else:
            base = {k: (row[i] if i < len(row) else "") for i, k in enumerate(fields)}
            base["code"] = str(base["code"])
            safeguards = []
        out.append(base)
        for sub in safeguards:
            if isinstance(sub, dict):
                out.append({"code": str(sub["code"]), "theme": base["title"],
                            "title": sub["title"], "objective": sub.get("objective", "")})
            else:
                d = {k: (sub[i] if i < len(sub) else "") for i, k in enumerate(sfields)}
                out.append({"code": str(d["code"]), "theme": base["title"],
                            "title": d["title"], "objective": d.get("objective", "")})
    return out


def normalize(item, catalogs):
    if item.get("mirror"):
        source = catalogs[item["mirror"]]
        guidance = item.get("guidance") or {}
        controls = []
        for c in expand_controls(source):
            text = guidance.get(c["code"]) or "Diretriz de implementação para {}: {}.".format(
                c["code"], c["title"])
            controls.append({"code": c["code"], "theme": c["theme"],
                             "title": c["title"], "objective": text})
    else:
        controls = expand_controls(item)
    return {
        "code": item["code"], "name": item["name"], "kind": item.get("kind", "norma"),
        "version": item.get("version"), "issuer": item.get("issuer"),
        "description": item.get("description"), "controls": controls,
    }


def register_catalogs(conn, catalogs=None):
    """Registra os catálogos globais (tenant_id NULL). Idempotente."""
    catalogs = catalogs or load_catalogs()
    created = 0
    for code, raw in catalogs.items():
        norm = normalize(raw, catalogs)
        fid = "fw_{}".format(norm["code"])
        if conn.execute("SELECT 1 FROM frameworks WHERE id=?", (fid,)).fetchone():
            continue
        with db.tx(conn):
            conn.execute(
                "INSERT INTO frameworks (id, tenant_id, code, name, kind, version, issuer,"
                " description, origin, created_at) VALUES (?,?,?,?,?,?,?,?,?,?)",
                (fid, None, norm["code"], norm["name"], norm["kind"], norm["version"],
                 norm["issuer"], norm["description"], "catalogo", db.utc_now()))
            conn.executemany(
                "INSERT INTO catalog_controls (framework_id, code, theme, title, objective)"
                " VALUES (?,?,?,?,?)",
                [(fid, c["code"], c["theme"], c["title"], c["objective"]) for c in norm["controls"]])
        created += 1
    return created


def create_custom_framework(conn, tenant_id, actor, role, code, name, description, controls,
                            version="1.0"):
    """Cadastra framework próprio do cliente com controles por ele definidos."""
    rbac.require(role, "framework.write")
    db.require_tenant(conn, tenant_id)
    if not controls:
        raise ValidationError("Informe ao menos um controle para o framework personalizado.")
    fid = db.new_id("fw")
    with db.tx(conn):
        conn.execute(
            "INSERT INTO frameworks (id, tenant_id, code, name, kind, version, issuer,"
            " description, origin, created_at) VALUES (?,?,?,?,?,?,?,?,?,?)",
            (fid, tenant_id, code, name, "personalizado", version, "cliente", description,
             "personalizado", db.utc_now()))
        for i, c in enumerate(controls, start=1):
            conn.execute(
                "INSERT INTO catalog_controls (framework_id, code, theme, title, objective)"
                " VALUES (?,?,?,?,?)",
                (fid, str(c.get("code") or "C-{:03d}".format(i)), c.get("theme") or "Personalizado",
                 c["title"], c.get("objective", "")))
        from . import audit_trail
        audit_trail.record(conn, tenant_id, actor, role, "framework.criar", "framework", fid,
                           {"code": code, "name": name, "controles": len(controls)})
    return fid


def list_frameworks(conn, tenant_id):
    """Frameworks visíveis ao tenant: catálogos globais + personalizados do tenant."""
    rows = conn.execute(
        "SELECT * FROM frameworks WHERE tenant_id IS NULL OR tenant_id=? ORDER BY code",
        (tenant_id,)).fetchall()
    return [dict(r) for r in rows]


def get_framework(conn, tenant_id, framework_id):
    row = conn.execute("SELECT * FROM frameworks WHERE id=?", (framework_id,)).fetchone()
    if not row or row["tenant_id"] not in (None, tenant_id):
        raise NotFound("Framework '{}' não está disponível para o tenant.".format(framework_id))
    return dict(row)


def catalog_controls(conn, framework_id):
    rows = conn.execute(
        "SELECT code, theme, title, objective FROM catalog_controls WHERE framework_id=?"
        " ORDER BY code", (framework_id,)).fetchall()
    return [dict(r) for r in rows]


def catalog_summary(conn):
    rows = conn.execute(
        "SELECT f.code, f.name, COUNT(c.id) AS controles FROM frameworks f"
        " LEFT JOIN catalog_controls c ON c.framework_id = f.id"
        " WHERE f.tenant_id IS NULL GROUP BY f.id ORDER BY f.code").fetchall()
    return [dict(r) for r in rows]