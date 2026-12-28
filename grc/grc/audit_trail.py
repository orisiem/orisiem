"""grc/audit_trail.py — trilha de auditoria encadeada por hash, isolada por tenant."""
import hashlib
import json

from . import db

GENESIS = "0" * 64


def canonical(payload):
    return json.dumps(payload or {}, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _material(prev_hash, tenant_id, actor, role, action, entity, entity_id, payload_json, created_at):
    return "|".join([prev_hash, tenant_id, str(actor), str(role), action, entity,
                     str(entity_id), payload_json, created_at])


def record(conn, tenant_id, actor, role, action, entity, entity_id, payload=None):
    payload_json = canonical(payload)
    last = conn.execute(
        "SELECT entry_hash FROM audit_log WHERE tenant_id=? ORDER BY seq DESC LIMIT 1",
        (tenant_id,)).fetchone()
    prev = last["entry_hash"] if last else GENESIS
    created = db.utc_now()
    entry_hash = hashlib.sha256(
        _material(prev, tenant_id, actor, role, action, entity, entity_id, payload_json, created).encode("utf-8")
    ).hexdigest()
    conn.execute(
        "INSERT INTO audit_log (tenant_id, actor, actor_role, action, entity, entity_id, payload,"
        " prev_hash, entry_hash, created_at) VALUES (?,?,?,?,?,?,?,?,?,?)",
        (tenant_id, actor, role, action, entity, str(entity_id), payload_json, prev, entry_hash, created))
    return entry_hash


def verify_chain(conn, tenant_id):
    """Recalcula a cadeia inteira do tenant. Retorna ok, quantidade e elo quebrado."""
    prev = GENESIS
    count = 0
    for r in conn.execute("SELECT * FROM audit_log WHERE tenant_id=? ORDER BY seq ASC", (tenant_id,)):
        calc = hashlib.sha256(_material(r["prev_hash"], r["tenant_id"], r["actor"], r["actor_role"],
                                         r["action"], r["entity"], r["entity_id"], r["payload"],
                                         r["created_at"]).encode("utf-8")).hexdigest()
        if r["prev_hash"] != prev or calc != r["entry_hash"]:
            return {"ok": False, "entries": count, "broken_seq": r["seq"]}
        prev = r["entry_hash"]
        count += 1
    return {"ok": True, "entries": count, "broken_seq": None}


def tail(conn, tenant_id, limit=50):
    rows = conn.execute(
        "SELECT seq, actor, actor_role, action, entity, entity_id, entry_hash, created_at"
        " FROM audit_log WHERE tenant_id=? ORDER BY seq DESC LIMIT ?", (tenant_id, limit)).fetchall()
    return [dict(r) for r in rows]