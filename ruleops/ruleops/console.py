"""Esquema JSON e payload para o console: regra <-> playbook <-> runbook."""

from . import coverage as coverage_mod
from .util import now

CONSOLE_SCHEMA = {
    "$id": "ori.ruleops/console/v1",
    "title": "Payload do console ORI - regra, playbook e runbook",
    "type": "object",
    "required": ["tenant_id", "generated_at", "coverage", "rows"],
    "properties": {
        "tenant_id": {"type": "string"},
        "generated_at": {"type": "string"},
        "coverage": {
            "type": "object",
            "required": ["enabled_rules", "gap_count", "target_gaps", "ok"],
            "properties": {
                "enabled_rules": {"type": "integer"},
                "gap_count": {"type": "integer"},
                "target_gaps": {"type": "integer"},
                "ok": {"type": "boolean"},
            },
        },
        "rows": {
            "type": "array",
            "items": {
                "type": "object",
                "required": ["rule", "playbook", "runbook", "approval", "gap"],
                "properties": {
                    "rule": {
                        "type": "object",
                        "required": ["id", "name", "category", "severity", "status"],
                        "properties": {
                            "id": {"type": "string"},
                            "name": {"type": "string"},
                            "category": {"type": "string"},
                            "severity": {"type": "string"},
                            "status": {"type": "string"},
                            "version": {"type": "integer"},
                        },
                    },
                    "playbook": {
                        "type": ["object", "null"],
                        "properties": {
                            "id": {"type": "string"},
                            "version": {"type": "integer"},
                            "status": {"type": "string"},
                            "content_hash": {"type": "string"},
                        },
                    },
                    "runbook": {
                        "type": ["object", "null"],
                        "properties": {
                            "id": {"type": "string"},
                            "version": {"type": "integer"},
                            "status": {"type": "string"},
                            "content_hash": {"type": "string"},
                            "diff_summary": {"type": ["string", "null"]},
                        },
                    },
                    "approval": {
                        "type": "object",
                        "required": ["state", "pending"],
                        "properties": {
                            "state": {
                                "enum": ["approved", "pending", "missing", "inactive"],
                            },
                            "pending": {"type": "array", "items": {"type": "string"}},
                        },
                    },
                    "gap": {"type": "boolean"},
                },
            },
        },
    },
}


def _state(entry):
    pb, rb = entry["playbook"], entry["runbook"]
    if pb is None or rb is None:
        return "missing"
    if pb["status"] == "approved" and rb["status"] == "approved":
        return "approved"
    if "inactive" in (pb["status"], rb["status"]):
        return "inactive"
    return "pending"


def render(conn, tenant_id, ts=None):
    cov = coverage_mod.coverage(conn, tenant_id)
    rows = []
    for entry in cov["rules"]:
        rule = entry["rule"]
        rows.append({
            "rule": {
                "id": rule["id"],
                "name": rule["name"],
                "category": rule["category"],
                "severity": rule["severity"],
                "status": rule["status"],
                "version": rule["version"],
                "sources": rule["sources"],
                "thresholds": rule["thresholds"],
                "scope": rule["scope"],
                "mitre": rule["mitre"],
            },
            "playbook": entry["playbook"],
            "runbook": entry["runbook"],
            "approval": {"state": _state(entry), "pending": entry["pending"]},
            "gap": entry["gap"],
        })
    return {
        "tenant_id": tenant_id,
        "generated_at": ts or now(),
        "coverage": {k: cov[k] for k in ("enabled_rules", "gap_count",
                                         "target_gaps", "ok")},
        "rows": rows,
    }