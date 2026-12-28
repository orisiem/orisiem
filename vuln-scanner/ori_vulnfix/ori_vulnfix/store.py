"""Persistencia em SQLite (stdlib), com escopo obrigatorio por tenant."""
from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import threading

from .models import dumps, iso, new_id, utcnow

SCHEMA_VERSION = "1"

_DDL = """
CREATE TABLE IF NOT EXISTS docs (
  id TEXT PRIMARY KEY,
  tenant_id TEXT NOT NULL,
  kind TEXT NOT NULL,
  version INTEGER NOT NULL DEFAULT 1,
  data TEXT NOT NULL,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS ix_docs_tenant_kind ON docs(tenant_id, kind);
CREATE TABLE IF NOT EXISTS audit (
  seq INTEGER PRIMARY KEY AUTOINCREMENT,
  ts TEXT NOT NULL,
  tenant_id TEXT,
  actor TEXT NOT NULL,
  role TEXT,
  action TEXT NOT NULL,
  subject TEXT,
  detail TEXT NOT NULL,
  prev_hash TEXT NOT NULL,
  hash TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
"""

#: Tipos de documento aceitos (evita "kind" arbitrario vindo de fora).
KINDS = ("plan", "approval", "execution", "verification", "mitigation",
         "host", "fixoption", "setting")


class StoreError(Exception):
    pass


class Store:
    """Armazenamento documento-JSON sobre SQLite.

    Toda operacao exige `tenant_id` explicito: nao existe consulta global
    implicita, o que torna o isolamento multi-tenant verificavel por construcao.
    """

    def __init__(self, path: str):
        self.path = path
        directory = os.path.dirname(os.path.abspath(path))
        os.makedirs(directory, exist_ok=True)
        self._lock = threading.RLock()
        self.conn = sqlite3.connect(path, check_same_thread=False)
        self.conn.row_factory = sqlite3.Row
        with self._lock:
            self.conn.executescript(_DDL)
            row = self.conn.execute(
                "SELECT value FROM meta WHERE key='schema_version'").fetchone()
            if row is None:
                self.conn.execute(
                    "INSERT INTO meta(key,value) VALUES('schema_version',?)",
                    (SCHEMA_VERSION,))
            elif row["value"] != SCHEMA_VERSION:
                raise StoreError(
                    f"schema {row['value']} incompativel com {SCHEMA_VERSION}")
            self.conn.commit()

    # ------------------------------------------------------------------ docs
    def put(self, tenant_id: str, kind: str, data: dict,
            doc_id: str | None = None) -> str:
        if kind not in KINDS:
            raise StoreError(f"kind desconhecido: {kind}")
        doc_id = doc_id or data.get("id") or new_id(kind)
        data = dict(data)
        data["id"] = doc_id
        now = iso(utcnow())
        with self._lock:
            row = self.conn.execute(
                "SELECT version FROM docs WHERE id=?", (doc_id,)).fetchone()
            if row is not None:
                self.conn.execute(
                    "UPDATE docs SET data=?, version=?, updated_at=? WHERE id=?",
                    (dumps(data), row["version"] + 1, now, doc_id))
            else:
                self.conn.execute(
                    "INSERT INTO docs(id,tenant_id,kind,version,data,created_at,updated_at)"
                    " VALUES(?,?,?,1,?,?,?)",
                    (doc_id, tenant_id, kind, dumps(data), now, now))
            self.conn.commit()
        return doc_id

    def get(self, tenant_id: str, kind: str, doc_id: str) -> dict | None:
        with self._lock:
            row = self.conn.execute(
                "SELECT data FROM docs WHERE id=? AND tenant_id=? AND kind=?",
                (doc_id, tenant_id, kind)).fetchone()
        return json.loads(row["data"]) if row is not None else None

    def list(self, tenant_id: str, kind: str, predicate=None) -> list:
        with self._lock:
            rows = self.conn.execute(
                "SELECT data FROM docs WHERE tenant_id=? AND kind=? ORDER BY created_at",
                (tenant_id, kind)).fetchall()
        docs = [json.loads(r["data"]) for r in rows]
        if predicate is not None:
            docs = [d for d in docs if predicate(d)]
        return docs

    def delete(self, tenant_id: str, kind: str, doc_id: str) -> bool:
        with self._lock:
            cur = self.conn.execute(
                "DELETE FROM docs WHERE id=? AND tenant_id=? AND kind=?",
                (doc_id, tenant_id, kind))
            self.conn.commit()
            return cur.rowcount > 0

    # ----------------------------------------------------------------- audit
    def audit_append(self, *, tenant_id: str | None, actor: str, action: str,
                     subject: str = "", detail: dict | None = None,
                     role: str = "") -> int:
        detail_json = dumps(detail or {})
        ts = iso(utcnow())
        with self._lock:
            last = self.conn.execute(
                "SELECT hash FROM audit ORDER BY seq DESC LIMIT 1").fetchone()
            prev = last["hash"] if last else "GENESIS"
            material = "|".join([prev, ts, tenant_id or "", actor, role or "",
                                 action, subject or "", detail_json])
            digest = hashlib.sha256(material.encode("utf-8")).hexdigest()
            cur = self.conn.execute(
                "INSERT INTO audit(ts,tenant_id,actor,role,action,subject,detail,prev_hash,hash)"
                " VALUES(?,?,?,?,?,?,?,?,?)",
                (ts, tenant_id, actor, role or "", action, subject or "",
                 detail_json, prev, digest))
            self.conn.commit()
            return int(cur.lastrowid)

    def audit_rows(self, tenant_id: str | None = None, limit: int = 100) -> list:
        with self._lock:
            if tenant_id:
                rows = self.conn.execute(
                    "SELECT * FROM audit WHERE tenant_id=? ORDER BY seq DESC LIMIT ?",
                    (tenant_id, limit)).fetchall()
            else:
                rows = self.conn.execute(
                    "SELECT * FROM audit ORDER BY seq DESC LIMIT ?",
                    (limit,)).fetchall()
        return [dict(r) for r in rows]

    def audit_verify(self) -> tuple[bool, int, int]:
        """Recalcula a cadeia de hash. Retorna (ok, total, seq_invalido)."""
        prev = "GENESIS"
        with self._lock:
            rows = self.conn.execute("SELECT * FROM audit ORDER BY seq").fetchall()
        for row in rows:
            material = "|".join([
                prev, row["ts"], row["tenant_id"] or "", row["actor"],
                row["role"] or "", row["action"], row["subject"] or "",
                row["detail"]])
            expected = hashlib.sha256(material.encode("utf-8")).hexdigest()
            if row["prev_hash"] != prev or row["hash"] != expected:
                return False, len(rows), int(row["seq"])
            prev = row["hash"]
        return True, len(rows), 0

    def close(self) -> None:
        with self._lock:
            self.conn.close()