"""Painel de cobertura: regras habilitadas sem playbook ou runbook."""

from . import documents, rules


def _doc_view(row):
    if row is None:
        return None
    return {
        "id": row["id"],
        "doc_key": row["doc_key"],
        "version": row["version"],
        "status": row["status"],
        "origin": row["origin"],
        "content_hash": row["content_hash"],
        "diff_summary": row["diff_summary"],
        "created_at": row["created_at"],
    }


def coverage(conn, tenant_id):
    entries = []
    gaps = []
    enabled = 0
    for rule in rules.list_rules(conn, tenant_id):
        pb = documents.current(conn, tenant_id, "playbook", rule["id"])
        rb = documents.current(conn, tenant_id, "runbook", rule["id"])
        pending = []
        if not pb or pb["status"] != "approved":
            pending.append("playbook")
        if not rb or rb["status"] != "approved":
            pending.append("runbook")
        is_enabled = rule["status"] == "enabled"
        if is_enabled:
            enabled += 1
        gap = is_enabled and bool(pending)
        entries.append({
            "rule": rule,
            "playbook": _doc_view(pb),
            "runbook": _doc_view(rb),
            "pending": pending,
            "gap": gap,
        })
        if gap:
            gaps.append({
                "rule_id": rule["id"],
                "name": rule["name"],
                "severity": rule["severity"],
                "missing": pending,
            })
    return {
        "tenant_id": tenant_id,
        "enabled_rules": enabled,
        "target_gaps": 0,
        "gap_count": len(gaps),
        "ok": len(gaps) == 0,
        "gaps": gaps,
        "rules": entries,
    }