"""Fluxo operacional: habilitar/desabilitar regra, aprovar documentos, atualizar regra."""

import difflib

from . import audit as audit_mod
from . import coverage, documents, events, generator, rbac, rules
from .config import DEFAULT_SETTINGS
from .rules import RuleOpsError, RuleNotFound, ValidationError
from .util import jdump, jload, now


# --- tenants e membros ------------------------------------------------------

def tenant_exists(conn, tenant_id):
    return conn.execute(
        "SELECT 1 FROM tenants WHERE id=?", (tenant_id,)
    ).fetchone() is not None


def create_tenant(conn, tenant_id, name, settings=None, actor="system", ts=None):
    ts = ts or now()
    if tenant_exists(conn, tenant_id):
        raise ValidationError("tenant ja existe: %s" % tenant_id)
    s = dict(DEFAULT_SETTINGS)
    if settings:
        s.update(settings)
    conn.execute(
        "INSERT INTO tenants(id,name,settings,created_at) VALUES(?,?,?,?)",
        (tenant_id, name, jdump(s), ts),
    )
    return {"id": tenant_id, "name": name, "settings": s}


def add_member(conn, tenant_id, subject, role):
    if role not in ("viewer", "analyst", "approver", "admin"):
        raise ValidationError("papel invalido: %s" % role)
    conn.execute(
        "INSERT OR REPLACE INTO memberships(tenant_id,subject,role) VALUES(?,?,?)",
        (tenant_id, subject, role),
    )


def _settings(conn, tenant_id):
    row = conn.execute(
        "SELECT settings FROM tenants WHERE id=?", (tenant_id,)
    ).fetchone()
    if row is None:
        raise RuleOpsError("tenant nao encontrado: %s" % tenant_id)
    s = dict(DEFAULT_SETTINGS)
    s.update(jload(row["settings"], {}))
    return s


# --- utilitarios internos ---------------------------------------------------

def _notify(conn, tenant_id, subject, body, ts):
    conn.execute(
        "INSERT INTO notifications(tenant_id,subject,body,created_at) VALUES(?,?,?,?)",
        (tenant_id, subject, body, ts),
    )


def _generate(kind, rule, tenant_id, version):
    if kind == "playbook":
        return generator.build_playbook(rule, tenant_id, version)
    return generator.build_runbook(rule, tenant_id, version)


def summarize_diff(old_text, new_text):
    diff = list(difflib.unified_diff(old_text.splitlines(),
                                     new_text.splitlines(),
                                     lineterm="", n=0))
    added = sum(1 for l in diff if l.startswith("+") and not l.startswith("+++"))
    removed = sum(1 for l in diff if l.startswith("-") and not l.startswith("---"))
    sections = sorted({
        l[3:].strip() for l in diff
        if (l.startswith("+##") or l.startswith("-##"))
    })
    resumo = "+%d/-%d linhas; secoes: %s" % (
        added, removed, ", ".join(sections) if sections else "nenhuma")
    return {"lines_added": added, "lines_removed": removed,
            "sections_changed": sections, "summary": resumo}


# --- isolamento de tenant ---------------------------------------------------

def _rule_tenant(conn, rule_id):
    row = conn.execute(
        "SELECT tenant_id FROM rules WHERE id=?", (rule_id,)
    ).fetchone()
    if row is None:
        raise RuleNotFound("regra nao encontrada: %s" % rule_id)
    return row["tenant_id"]


def _assert_rule_scope(conn, tenant_id, rule_id):
    """Valida o tenant ANTES de qualquer mutacao no fluxo de habilitacao.

    Regra de outro tenant e tratada como acesso negado (PermissionDenied): o
    ator nao opera nem descobre regras fora do seu tenant, e a regra estrangeira
    nunca e habilitada.
    """
    if _rule_tenant(conn, rule_id) != tenant_id:
        raise rbac.PermissionDenied(
            "regra %s nao pertence ao tenant %s" % (rule_id, tenant_id))


# --- habilitar / desabilitar -------------------------------------------------

def enable_rule(conn, tenant_id, actor, rule_id, override=False, ts=None):
    ts = ts or now()
    if override:
        rbac.require(conn, tenant_id, actor, "rule:enable:override")
    else:
        rbac.require(conn, tenant_id, actor, "rule:enable")
    _assert_rule_scope(conn, tenant_id, rule_id)
    return _enable(conn, tenant_id, actor, rule_id, ts, override=override)


def _enable(conn, tenant_id, actor, rule_id, ts, override=False):
    rule = rules.get_rule(conn, tenant_id, rule_id)
    if rule["status"] == "enabled":
        return {"status": "already_enabled", "rule_id": rule_id, "generated": []}

    if override:
        # Bypass administrativo: habilita SEM gerar playbook/runbook.
        # A lacuna aparece explicitamente no painel de cobertura ate ser reparada.
        conn.execute(
            "UPDATE rules SET status='enabled', enabled_at=?, pending_enable=0, "
            "updated_at=? WHERE id=? AND tenant_id=?",
            (ts, ts, rule_id, tenant_id),
        )
        audit_mod.append(conn, tenant_id, actor, "rule.enabled", "rule", rule_id,
                         {"override": True, "playbook_id": None,
                          "runbook_id": None, "coverage_gap": True}, ts)
        events.emit(conn, tenant_id, "rule.enabled",
                    {"rule_id": rule_id, "category": rule["category"],
                     "severity": rule["severity"], "playbook_id": None,
                     "runbook_id": None, "playbook_version": None,
                     "runbook_version": None, "override": True,
                     "coverage_gap": True}, ts)
        return {"status": "enabled", "rule_id": rule_id, "generated": [],
                "playbook_id": None, "runbook_id": None, "override": True}

    settings = _settings(conn, tenant_id)
    generated = []

    for kind in ("playbook", "runbook"):
        cur = documents.current(conn, tenant_id, kind, rule_id)
        if cur is None:
            text, h, _ = _generate(kind, rule, tenant_id, 1)
            doc_id = documents.create_version(
                conn, tenant_id, kind, rule_id, 1, "draft", text, h,
                actor, ts, origin="generated")
            audit_mod.append(conn, tenant_id, actor, "doc.generated", kind, doc_id,
                             {"rule_id": rule_id, "version": 1,
                              "category": rule["category"],
                              "severity": rule["severity"]}, ts)
            events.emit(conn, tenant_id, "%s.generated" % kind,
                        {"rule_id": rule_id, "doc_id": doc_id, "version": 1,
                         "category": rule["category"],
                         "severity": rule["severity"]}, ts)
            generated.append(kind)
        elif cur["status"] == "inactive":
            documents.set_status(conn, tenant_id, kind, cur["id"], "approved")
            audit_mod.append(conn, tenant_id, actor, "doc.reactivated", kind,
                             cur["id"],
                             {"rule_id": rule_id, "version": cur["version"]}, ts)
        elif cur["status"] == "approved":
            audit_mod.append(conn, tenant_id, actor, "doc.reused", kind, cur["id"],
                             {"rule_id": rule_id, "version": cur["version"]}, ts)

    if not settings.get("require_approval", True):
        for kind in ("playbook", "runbook"):
            cur = documents.current(conn, tenant_id, kind, rule_id)
            if cur["status"] == "draft":
                documents.approve_version(
                    conn, tenant_id, kind, cur["id"], actor,
                    "auto-aprovado por configuracao do tenant", ts)
                audit_mod.append(conn, tenant_id, actor, "doc.auto_approved", kind,
                                 cur["id"],
                                 {"rule_id": rule_id, "version": cur["version"]}, ts)

    cur_pb = documents.current(conn, tenant_id, "playbook", rule_id)
    cur_rb = documents.current(conn, tenant_id, "runbook", rule_id)
    ready = cur_pb["status"] == "approved" and cur_rb["status"] == "approved"

    if ready:
        conn.execute(
            "UPDATE rules SET status='enabled', enabled_at=?, pending_enable=0, "
            "updated_at=? WHERE id=? AND tenant_id=?",
            (ts, ts, rule_id, tenant_id),
        )
        audit_mod.append(conn, tenant_id, actor, "rule.enabled", "rule", rule_id,
                         {"override": False, "playbook_id": cur_pb["id"],
                          "runbook_id": cur_rb["id"]}, ts)
        events.emit(conn, tenant_id, "rule.enabled",
                    {"rule_id": rule_id, "category": rule["category"],
                     "severity": rule["severity"], "playbook_id": cur_pb["id"],
                     "runbook_id": cur_rb["id"],
                     "playbook_version": cur_pb["version"],
                     "runbook_version": cur_rb["version"],
                     "override": False}, ts)
        return {"status": "enabled", "rule_id": rule_id, "generated": generated,
                "playbook_id": cur_pb["id"], "runbook_id": cur_rb["id"]}

    pending = [k for k, c in (("playbook", cur_pb), ("runbook", cur_rb))
               if c["status"] != "approved"]
    conn.execute(
        "UPDATE rules SET pending_enable=1, updated_at=? WHERE id=? AND tenant_id=?",
        (ts, rule_id, tenant_id),
    )
    audit_mod.append(conn, tenant_id, actor, "rule.pending_approval", "rule",
                     rule_id, {"pending": pending}, ts)
    return {"status": "pending_approval", "rule_id": rule_id,
            "generated": generated, "pending": pending,
            "playbook_id": cur_pb["id"], "runbook_id": cur_rb["id"]}


def disable_rule(conn, tenant_id, actor, rule_id, inactivate_docs=True, ts=None):
    ts = ts or now()
    rbac.require(conn, tenant_id, actor, "rule:enable")
    rule = rules.get_rule(conn, tenant_id, rule_id)
    if rule["status"] != "enabled":
        return {"status": "already_disabled", "rule_id": rule_id}
    conn.execute(
        "UPDATE rules SET status='disabled', pending_enable=0, updated_at=? "
        "WHERE id=? AND tenant_id=?",
        (ts, rule_id, tenant_id),
    )
    inactivated = []
    if inactivate_docs:
        for kind in ("playbook", "runbook"):
            cur = documents.current(conn, tenant_id, kind, rule_id)
            if cur and cur["status"] == "approved":
                documents.set_status(conn, tenant_id, kind, cur["id"], "inactive")
                audit_mod.append(conn, tenant_id, actor, "doc.inactivated", kind,
                                 cur["id"],
                                 {"rule_id": rule_id, "version": cur["version"]}, ts)
                inactivated.append(cur["id"])
    audit_mod.append(conn, tenant_id, actor, "rule.disabled", "rule", rule_id,
                     {"inactivated": inactivated,
                      "inactivate_docs": bool(inactivate_docs)}, ts)
    return {"status": "disabled", "rule_id": rule_id, "inactivated": inactivated}


# --- aprovacao ---------------------------------------------------------------

def approve_document(conn, tenant_id, actor, kind, doc_id, note=None, ts=None):
    ts = ts or now()
    rbac.require(conn, tenant_id, actor, "doc:approve")
    row = documents.get_version(conn, tenant_id, kind, doc_id)
    if row["status"] == "approved":
        return {"status": "already_approved", "doc_id": doc_id, "kind": kind}
    if row["status"] == "superseded":
        raise RuleOpsError("versao superada nao pode ser aprovada: %s" % doc_id)
    documents.approve_version(conn, tenant_id, kind, doc_id, actor, note, ts)
    audit_mod.append(conn, tenant_id, actor, "doc.approved", kind, doc_id,
                     {"rule_id": row["rule_id"], "version": row["version"],
                      "note": note or ""}, ts)
    out = {"status": "approved", "doc_id": doc_id, "kind": kind}
    rule = rules.get_rule(conn, tenant_id, row["rule_id"])
    if rule["status"] != "enabled" and rule["pending_enable"]:
        res = _enable(conn, tenant_id, actor, rule["id"], ts)
        out["rule"] = res["status"]
    return out


# --- atualizacao de regra com versionamento de documentos --------------------

def update_rule(conn, tenant_id, actor, rule_id, changes, ts=None):
    ts = ts or now()
    out = rules.update_rule(conn, tenant_id, actor, rule_id, changes, ts=ts)
    if not out["relevant"]:
        return {"rule": out["rule"], "changed": out["changed"],
                "relevant": [], "documents": {}}

    settings = _settings(conn, tenant_id)
    rule = out["rule"]
    new_status = "draft" if settings.get("require_approval", True) else "approved"
    result = {}

    rb = documents.current(conn, tenant_id, "runbook", rule_id)
    if rb is not None:
        version = rb["version"] + 1
        text, h, _ = generator.build_runbook(rule, tenant_id, version)
        diff = summarize_diff(rb["content"], text)
        doc_id = documents.create_version(
            conn, tenant_id, "runbook", rule_id, version, new_status, text, h,
            actor, ts, origin="generated", diff_summary=jdump(diff))
        if new_status == "approved":
            documents.approve_version(conn, tenant_id, "runbook", doc_id, actor,
                                      "auto-aprovado por configuracao do tenant", ts)
        audit_mod.append(conn, tenant_id, actor, "runbook.versioned", "runbook",
                         doc_id, {"rule_id": rule_id, "from": rb["version"],
                                  "to": version, "diff": diff}, ts)
        events.emit(conn, tenant_id, "runbook.updated",
                    {"rule_id": rule_id, "doc_id": doc_id,
                     "from_version": rb["version"], "to_version": version,
                     "diff": diff, "reason": out["relevant"]}, ts)
        _notify(conn, tenant_id, "Nova versao de runbook gerada",
                "Regra %s: %s. Motivo: %s." % (rule_id, diff["summary"],
                                               ", ".join(out["relevant"])), ts)
        result["runbook"] = {"doc_id": doc_id, "version": version,
                             "status": new_status, "diff": diff}

    if any(f in ("severity", "category") for f in out["relevant"]):
        pb = documents.current(conn, tenant_id, "playbook", rule_id)
        if pb is not None:
            version = pb["version"] + 1
            text, h, _ = generator.build_playbook(rule, tenant_id, version)
            doc_id = documents.create_version(
                conn, tenant_id, "playbook", rule_id, version, new_status, text, h,
                actor, ts, origin="generated")
            if new_status == "approved":
                documents.approve_version(conn, tenant_id, "playbook", doc_id, actor,
                                          "auto-aprovado por configuracao do tenant", ts)
            audit_mod.append(conn, tenant_id, actor, "playbook.versioned",
                             "playbook", doc_id,
                             {"rule_id": rule_id, "from": pb["version"],
                              "to": version, "reason": out["relevant"]}, ts)
            events.emit(conn, tenant_id, "playbook.generated",
                        {"rule_id": rule_id, "doc_id": doc_id, "version": version,
                         "reason": out["relevant"]}, ts)
            result["playbook"] = {"doc_id": doc_id, "version": version,
                                  "status": new_status}

    return {"rule": rule, "changed": out["changed"], "relevant": out["relevant"],
            "documents": result}


# --- reparo de cobertura -------------------------------------------------------

def repair_coverage(conn, tenant_id, actor, ts=None):
    ts = ts or now()
    rbac.require(conn, tenant_id, actor, "rule:enable")
    settings = _settings(conn, tenant_id)
    auto = not settings.get("require_approval", True)
    fixed = []
    cov = coverage.coverage(conn, tenant_id)
    for gap in cov["gaps"]:
        rule = rules.get_rule(conn, tenant_id, gap["rule_id"])
        for kind in ("playbook", "runbook"):
            cur = documents.current(conn, tenant_id, kind, rule["id"])
            if cur is not None and cur["status"] == "approved":
                continue
            if cur is not None and cur["status"] == "draft":
                if auto:
                    documents.approve_version(conn, tenant_id, kind, cur["id"], actor,
                                              "auto-aprovado no reparo de cobertura", ts)
                    audit_mod.append(conn, tenant_id, actor, "doc.auto_approved", kind,
                                     cur["id"], {"rule_id": rule["id"]}, ts)
                    fixed.append(cur["id"])
                continue
            version = (cur["version"] + 1) if cur else 1
            text, h, _ = _generate(kind, rule, tenant_id, version)
            status = "approved" if auto else "draft"
            doc_id = documents.create_version(
                conn, tenant_id, kind, rule["id"], version, status, text, h,
                actor, ts, origin="generated")
            if auto:
                documents.approve_version(conn, tenant_id, kind, doc_id, actor,
                                          "auto-aprovado no reparo de cobertura", ts)
            audit_mod.append(conn, tenant_id, actor, "doc.generated", kind, doc_id,
                             {"rule_id": rule["id"], "version": version,
                              "origin": "coverage_repair"}, ts)
            events.emit(conn, tenant_id, "%s.generated" % kind,
                        {"rule_id": rule["id"], "doc_id": doc_id,
                         "version": version, "origin": "coverage_repair"}, ts)
            fixed.append(doc_id)
    return {"fixed": fixed, "coverage": coverage.coverage(conn, tenant_id)}


# --- notificacoes -------------------------------------------------------------

def notifications(conn, tenant_id):
    rows = conn.execute(
        "SELECT subject, body, created_at FROM notifications WHERE tenant_id=? "
        "ORDER BY id ASC", (tenant_id,),
    ).fetchall()
    return [dict(r) for r in rows]