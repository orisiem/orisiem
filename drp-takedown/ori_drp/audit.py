# ori_drp/audit.py
"""Trilha de auditoria append-only com encadeamento por hash."""
from __future__ import annotations

import hashlib
import json
import sqlite3
from typing import Any

from .models import utcnow

GENESIS = "0" * 64


def _canon(payload: Any) -> str:
    """Serialização canônica (chaves ordenadas, sem espaços) para hash estável."""
    return json.dumps(payload, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def append_audit(
    conn: sqlite3.Connection,
    *,
    actor: str,
    action: str,
    entity: str,
    entity_id: str | None = None,
    tenant_id: str | None = None,
    payload: dict[str, Any] | None = None,
) -> str:
    """Anexa um evento de auditoria e retorna o hash do evento."""
    row = conn.execute("SELECT hash FROM audit_log ORDER BY seq DESC LIMIT 1").fetchone()
    prev = row["hash"] if row else GENESIS
    ts = utcnow()
    body = {
        "ts": ts,
        "actor": actor,
        "action": action,
        "tenant_id": tenant_id,
        "entity": entity,
        "entity_id": entity_id,
        "payload": payload or {},
    }
    digest = hashlib.sha256((prev + "|" + _canon(body)).encode("utf-8")).hexdigest()
    conn.execute(
        "INSERT INTO audit_log (ts, actor, action, tenant_id, entity, entity_id, payload, prev_hash, hash) "
        "VALUES (?,?,?,?,?,?,?,?,?)",
        (ts, actor, action, tenant_id, entity, entity_id, _canon(payload or {}), prev, digest),
    )
    return digest


def verify_chain(conn: sqlite3.Connection) -> dict[str, Any]:
    """Recalcula a cadeia e aponta sequências adulteradas, se existirem."""
    prev = GENESIS
    checked = 0
    problems: list[int] = []
    for row in conn.execute("SELECT * FROM audit_log ORDER BY seq"):
        checked += 1
        body = {
            "ts": row["ts"],
            "actor": row["actor"],
            "action": row["action"],
            "tenant_id": row["tenant_id"],
            "entity": row["entity"],
            "entity_id": row["entity_id"],
            "payload": json.loads(row["payload"] or "{}"),
        }
        expected = hashlib.sha256((prev + "|" + _canon(body)).encode("utf-8")).hexdigest()
        if row["prev_hash"] != prev or row["hash"] != expected:
            problems.append(row["seq"])
        prev = row["hash"]
    return {"ok": not problems, "checked": checked, "problems": problems}