"""Armazenamento versionado de playbooks e runbooks."""

import hashlib

from .rules import RuleOpsError, TenantMismatch, ValidationError

TABLE = {"playbook": "playbook_versions", "runbook": "runbook_versions"}
FORMAT = {"playbook": "yaml", "runbook": "markdown"}


def _doc_id(kind, rule_id, version):
    return "%s:%s#v%d" % (kind, rule_id, version)


def doc_key(kind, rule_id):
    return "%s:%s" % (kind, rule_id)


def get_version(conn, tenant_id, kind, doc_id):
    row = conn.execute(
        "SELECT * FROM %s WHERE id=?" % TABLE[kind], (doc_id,)
    ).fetchone()
    if row is None:
        raise RuleOpsError("documento nao encontrado: %s" % doc_id)
    if row["tenant_id"] != tenant_id:
        raise TenantMismatch("documento %s pertence a outro tenant" % doc_id)
    return dict(row)


def list_versions(conn, tenant_id, kind, rule_id):
    rows = conn.execute(
        "SELECT * FROM %s WHERE tenant_id=? AND rule_id=? ORDER BY version ASC"
        % TABLE[kind],
        (tenant_id, rule_id),
    ).fetchall()
    return [dict(r) for r in rows]


def current(conn, tenant_id, kind, rule_id):
    rows = list_versions(conn, tenant_id, kind, rule_id)
    return rows[-1] if rows else None


def has_approved(conn, tenant_id, kind, rule_id):
    row = conn.execute(
        "SELECT COUNT(*) AS n FROM %s WHERE tenant_id=? AND rule_id=? AND status='approved'"
        % TABLE[kind],
        (tenant_id, rule_id),
    ).fetchone()
    return row["n"] > 0


def create_version(conn, tenant_id, kind, rule_id, version, status, content,
                   content_hash, actor, ts, origin="generated", diff_summary=None):
    tbl = TABLE[kind]
    conn.execute(
        "UPDATE %s SET status='superseded' WHERE tenant_id=? AND rule_id=? AND version<?"
        % tbl,
        (tenant_id, rule_id, version),
    )
    doc_id = _doc_id(kind, rule_id, version)
    conn.execute(
        "INSERT INTO %s(id,tenant_id,rule_id,doc_key,version,status,content,"
        "content_hash,format,origin,diff_summary,created_at,created_by) "
        "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)" % tbl,
        (doc_id, tenant_id, rule_id, doc_key(kind, rule_id), version, status,
         content, content_hash, FORMAT[kind], origin, diff_summary, ts, actor),
    )
    return doc_id


def set_status(conn, tenant_id, kind, doc_id, status):
    get_version(conn, tenant_id, kind, doc_id)
    conn.execute(
        "UPDATE %s SET status=? WHERE id=? AND tenant_id=?" % TABLE[kind],
        (status, doc_id, tenant_id),
    )
    return status


def approve_version(conn, tenant_id, kind, doc_id, actor, note, ts):
    row = get_version(conn, tenant_id, kind, doc_id)
    if row["status"] == "approved":
        return False
    conn.execute(
        "UPDATE %s SET status='approved' WHERE id=? AND tenant_id=?" % TABLE[kind],
        (doc_id, tenant_id),
    )
    conn.execute(
        "INSERT OR REPLACE INTO approvals(id,tenant_id,doc_kind,doc_id,status,"
        "requested_by,decided_by,decided_at,note,created_at) "
        "VALUES(?,?,?,?,?,?,?,?,?,?)",
        (doc_id + "#ap", tenant_id, kind, doc_id, "approved", row["created_by"],
         actor, ts, note or "", ts),
    )
    return True


def approvals(conn, tenant_id, doc_id=None):
    if doc_id:
        rows = conn.execute(
            "SELECT * FROM approvals WHERE tenant_id=? AND doc_id=?",
            (tenant_id, doc_id),
        ).fetchall()
    else:
        rows = conn.execute(
            "SELECT * FROM approvals WHERE tenant_id=? ORDER BY created_at ASC",
            (tenant_id,),
        ).fetchall()
    return [dict(r) for r in rows]