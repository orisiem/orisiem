"""Trilha de auditoria de exportações (em memória, JSONL e SQLite)."""
from __future__ import annotations

import json
import os
import sqlite3
import threading
from typing import Any, Dict, List, Optional

COLUMNS = (
    "audit_id", "timestamp", "tenant_id", "actor_id", "actor_role", "context", "format",
    "mode", "status", "rows_requested", "rows_exported", "masked_fields", "filters",
    "export_id", "job_id", "content_sha256", "size_bytes", "source_app",
)


def make_event(**fields: Any) -> Dict[str, Any]:
    event = {name: fields.get(name) for name in COLUMNS}
    event["masked_fields"] = list(event.get("masked_fields") or [])
    event["filters"] = dict(event.get("filters") or {})
    event["source_app"] = event.get("source_app") or "ori_export"
    return event


class AuditSink:
    """Contrato base de um destino de auditoria."""

    def record(self, event: Dict[str, Any]) -> None:  # pragma: no cover - interface
        raise NotImplementedError

    def tail(self, limit: int = 50) -> List[Dict[str, Any]]:  # pragma: no cover
        return []


class MemoryAuditSink(AuditSink):
    def __init__(self):
        self.events: List[Dict[str, Any]] = []
        self._lock = threading.Lock()

    def record(self, event: Dict[str, Any]) -> None:
        with self._lock:
            self.events.append(dict(event))

    def tail(self, limit: int = 50) -> List[Dict[str, Any]]:
        with self._lock:
            return list(self.events[-limit:])


class JsonlAuditSink(AuditSink):
    """Trilha append-only em arquivo .jsonl (retenção/rotação externas)."""

    def __init__(self, path: str):
        self.path = path
        self._lock = threading.Lock()
        directory = os.path.dirname(os.path.abspath(path))
        if directory:
            os.makedirs(directory, exist_ok=True)

    def record(self, event: Dict[str, Any]) -> None:
        line = json.dumps(event, ensure_ascii=False, sort_keys=True)
        with self._lock:
            with open(self.path, "a", encoding="utf-8") as handle:
                handle.write(line + "\n")


class SqliteAuditSink(AuditSink):
    """Trilha durável em SQLite (stdlib), adequada para produção single-node."""

    def __init__(self, path: str = "ori_export_audit.sqlite3"):
        self.path = path
        self._lock = threading.Lock()
        self._conn = sqlite3.connect(path, check_same_thread=False)
        self._conn.execute(
            """CREATE TABLE IF NOT EXISTS ori_export_audit (
                audit_id TEXT PRIMARY KEY,
                timestamp TEXT,
                tenant_id TEXT,
                actor_id TEXT,
                actor_role TEXT,
                context TEXT,
                format TEXT,
                mode TEXT,
                status TEXT,
                rows_requested INTEGER,
                rows_exported INTEGER,
                masked_fields TEXT,
                filters TEXT,
                export_id TEXT,
                job_id TEXT,
                content_sha256 TEXT,
                size_bytes INTEGER,
                source_app TEXT
            )"""
        )
        self._conn.execute("CREATE INDEX IF NOT EXISTS ix_audit_tenant ON ori_export_audit(tenant_id, timestamp)")
        self._conn.commit()

    def record(self, event: Dict[str, Any]) -> None:
        row = dict(event)
        row["masked_fields"] = json.dumps(row.get("masked_fields") or [], ensure_ascii=False)
        row["filters"] = json.dumps(row.get("filters") or {}, ensure_ascii=False, sort_keys=True)
        placeholders = ", ".join("?" for _ in COLUMNS)
        with self._lock:
            self._conn.execute(
                f"INSERT OR REPLACE INTO ori_export_audit ({', '.join(COLUMNS)}) VALUES ({placeholders})",
                tuple(row.get(name) for name in COLUMNS),
            )
            self._conn.commit()

    def tail(self, limit: int = 50, tenant_id: Optional[str] = None) -> List[Dict[str, Any]]:
        with self._lock:
            if tenant_id:
                cur = self._conn.execute(
                    f"SELECT {', '.join(COLUMNS)} FROM ori_export_audit WHERE tenant_id = ? "
                    "ORDER BY timestamp DESC LIMIT ?",
                    (tenant_id, limit),
                )
            else:
                cur = self._conn.execute(
                    f"SELECT {', '.join(COLUMNS)} FROM ori_export_audit ORDER BY timestamp DESC LIMIT ?",
                    (limit,),
                )
            records = []
            for values in cur.fetchall():
                item = dict(zip(COLUMNS, values))
                item["masked_fields"] = json.loads(item["masked_fields"] or "[]")
                item["filters"] = json.loads(item["filters"] or "{}")
                records.append(item)
            return records

    def close(self) -> None:
        with self._lock:
            self._conn.close()