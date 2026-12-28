"""Regras de deteccao: CRUD, validacao e deteccao de mudanca relevante."""

import uuid

from . import audit as audit_mod
from . import rbac
from .config import CATEGORIES, RELEVANT_FIELDS, SEVERITIES
from .util import jdump, jload, now


class RuleOpsError(Exception):
    pass


class TenantMismatch(RuleOpsError):
    pass


class RuleNotFound(RuleOpsError):
    pass


class ValidationError(RuleOpsError):
    pass


EDITABLE = ("name", "description", "category", "severity", "sources", "fields",
            "thresholds", "scope", "mitre")


def _decorate(row):
    d = dict(row)
    for k in ("sources", "fields", "mitre"):
        d[k] = jload(d[k], [])
    for k in ("thresholds", "scope"):
        d[k] = jload(d[k], {})
    return d


def create_rule(conn, tenant_id, actor, spec, ts=None):
    ts = ts or now()
    rbac.require(conn, tenant_id, actor, "rule:write")
    cat = spec.get("category", "generic")
    sev = spec.get("severity", "medium")
    if cat not in CATEGORIES:
        raise ValidationError("categoria invalida: %s" % cat)
    if sev not in SEVERITIES:
        raise ValidationError("severidade invalida: %s" % sev)
    if not spec.get("name"):
        raise ValidationError("nome da regra obrigatorio")
    rule_id = spec.get("id") or ("rl-" + uuid.uuid4().hex[:10])
    conn.execute(
        "INSERT INTO rules(id,tenant_id,name,description,category,severity,status,"
        "sources,fields,thresholds,scope,mitre,version,pending_enable,created_at,"
        "updated_at,enabled_at,created_by) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
        (rule_id, tenant_id, spec["name"], spec.get("description", ""), cat, sev,
         "disabled", jdump(list(spec.get("sources", []))),
         jdump(list(spec.get("fields", []))),
         jdump(dict(spec.get("thresholds", {}))),
         jdump(dict(spec.get("scope", {}))),
         jdump(list(spec.get("mitre", []))), 1, 0, ts, ts, None, actor),
    )
    audit_mod.append(conn, tenant_id, actor, "rule.created", "rule", rule_id,
                     {"category": cat, "severity": sev, "status": "disabled"}, ts)
    return get_rule(conn, tenant_id, rule_id)


def get_rule(conn, tenant_id, rule_id):
    row = conn.execute("SELECT * FROM rules WHERE id=?", (rule_id,)).fetchone()
    if row is None:
        raise RuleNotFound("regra nao encontrada: %s" % rule_id)
    if row["tenant_id"] != tenant_id:
        raise TenantMismatch("regra %s pertence a outro tenant" % rule_id)
    return _decorate(row)


def list_rules(conn, tenant_id):
    rows = conn.execute(
        "SELECT * FROM rules WHERE tenant_id=? ORDER BY name ASC", (tenant_id,)
    ).fetchall()
    return [_decorate(r) for r in rows]


def update_rule(conn, tenant_id, actor, rule_id, changes, ts=None):
    ts = ts or now()
    rbac.require(conn, tenant_id, actor, "rule:write")
    rule = get_rule(conn, tenant_id, rule_id)
    changed = []
    relevant = []
    for k, v in changes.items():
        if k not in EDITABLE:
            raise ValidationError("campo nao editavel: %s" % k)
        if k == "category" and v not in CATEGORIES:
            raise ValidationError("categoria invalida: %s" % v)
        if k == "severity" and v not in SEVERITIES:
            raise ValidationError("severidade invalida: %s" % v)
        if v != rule[k]:
            changed.append(k)
            if k in RELEVANT_FIELDS:
                relevant.append(k)
    if not changed:
        return {"rule": rule, "changed": [], "relevant": [], "ts": ts}
    new = dict(rule)
    for k in changed:
        new[k] = changes[k]
    version = rule["version"] + 1
    conn.execute(
        "UPDATE rules SET name=?,description=?,category=?,severity=?,sources=?,"
        "fields=?,thresholds=?,scope=?,mitre=?,version=?,updated_at=? "
        "WHERE id=? AND tenant_id=?",
        (new["name"], new["description"], new["category"], new["severity"],
         jdump(list(new["sources"])), jdump(list(new["fields"])),
         jdump(dict(new["thresholds"])), jdump(dict(new["scope"])),
         jdump(list(new["mitre"])), version, ts, rule_id, tenant_id),
    )
    audit_mod.append(conn, tenant_id, actor, "rule.updated", "rule", rule_id,
                     {"changed": changed, "relevant": relevant,
                      "version": version}, ts)
    return {"rule": get_rule(conn, tenant_id, rule_id), "changed": changed,
            "relevant": relevant, "ts": ts}