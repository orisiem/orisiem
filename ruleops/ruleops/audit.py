"""Auditoria encadeada por hash, por tenant."""

import hashlib

from .util import jdump, jload

GENESIS = "0" * 64


def _body(tenant_id, ts, actor, action, entity, entity_id, payload):
    return {
        "tenant": tenant_id,
        "ts": ts,
        "actor": actor,
        "action": action,
        "entity": entity,
        "entity_id": entity_id,
        "payload": payload,
    }


def _chain_hash(prev_hash, body):
    return hashlib.sha256((prev_hash + jdump(body)).encode("utf-8")).hexdigest()


def append(conn, tenant_id, actor, action, entity, entity_id, payload, ts):
    row = conn.execute(
        "SELECT hash FROM audit_log WHERE tenant_id=? ORDER BY id DESC LIMIT 1",
        (tenant_id,),
    ).fetchone()
    prev = row["hash"] if row else GENESIS
    body = _body(tenant_id, ts, actor, action, entity, entity_id, payload or {})
    h = _chain_hash(prev, body)
    conn.execute(
        "INSERT INTO audit_log(tenant_id,ts,actor,action,entity,entity_id,"
        "payload,prev_hash,hash) VALUES(?,?,?,?,?,?,?,?,?)",
        (tenant_id, ts, actor, action, entity, entity_id,
         jdump(payload or {}), prev, h),
    )
    return h


def verify_chain(conn, tenant_id):
    rows = conn.execute(
        "SELECT * FROM audit_log WHERE tenant_id=? ORDER BY id ASC", (tenant_id,)
    ).fetchall()
    prev = GENESIS
    ok = True
    for r in rows:
        body = _body(r["tenant_id"], r["ts"], r["actor"], r["action"],
                     r["entity"], r["entity_id"], jload(r["payload"], {}))
        expected = _chain_hash(prev, body)
        if r["prev_hash"] != prev or r["hash"] != expected:
            ok = False
        prev = r["hash"]
    return ok


def entries(conn, tenant_id, limit=200):
    rows = conn.execute(
        "SELECT ts, actor, action, entity, entity_id, payload, hash "
        "FROM audit_log WHERE tenant_id=? ORDER BY id ASC LIMIT ?",
        (tenant_id, limit),
    ).fetchall()
    return [dict(r) for r in rows]