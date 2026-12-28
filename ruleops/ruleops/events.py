"""Barramento de integracao (outbox transacional por tenant)."""

from .config import EVENT_TYPES
from .util import jdump, jload, now


def emit(conn, tenant_id, event_type, payload, ts=None):
    if event_type not in EVENT_TYPES:
        raise ValueError("tipo de evento nao permitido: %s" % event_type)
    conn.execute(
        "INSERT INTO events(tenant_id,type,payload,created_at) VALUES(?,?,?,?)",
        (tenant_id, event_type, jdump(payload), ts or now()),
    )


def list_events(conn, tenant_id, event_type=None):
    if event_type:
        rows = conn.execute(
            "SELECT * FROM events WHERE tenant_id=? AND type=? ORDER BY id ASC",
            (tenant_id, event_type),
        ).fetchall()
    else:
        rows = conn.execute(
            "SELECT * FROM events WHERE tenant_id=? ORDER BY id ASC",
            (tenant_id,),
        ).fetchall()
    return [
        {
            "id": r["id"],
            "type": r["type"],
            "payload": jload(r["payload"], {}),
            "created_at": r["created_at"],
            "delivered": bool(r["delivered"]),
        }
        for r in rows
    ]


def drain(conn, tenant_id, limit=100):
    rows = conn.execute(
        "SELECT * FROM events WHERE tenant_id=? AND delivered=0 "
        "ORDER BY id ASC LIMIT ?",
        (tenant_id, limit),
    ).fetchall()
    for r in rows:
        conn.execute("UPDATE events SET delivered=1 WHERE id=?", (r["id"],))
    return [
        {"id": r["id"], "type": r["type"],
         "payload": jload(r["payload"], {}), "created_at": r["created_at"]}
        for r in rows
    ]