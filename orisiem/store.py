"""Persistencia: casos e auditoria em SQLite; eventos e alertas em memoria.

Eventos e alertas sao guardados em janelas (deque) separadas por tenant,
com tamanho maximo configuravel. Consultas por tenant custam O(limit),
nao O(total de eventos).
"""
from __future__ import annotations

import hashlib
import json
import sqlite3
import threading
import uuid
from collections import deque
from datetime import timedelta
from itertools import islice
from typing import Any

from .models import Alert, Event, utcnow

SLA_HOURS = {"critical": 1, "high": 4, "medium": 24, "low": 120, "info": 120}
_MAX_DEDUP = 50_000


class Store:
    """Armazem do nucleo: eventos/alertas em memoria, casos/auditoria em SQLite."""

    def __init__(self, path: str = ":memory:", max_events: int = 5000,
                 max_alerts: int = 5000):
        self._lock = threading.Lock()
        self._conn = sqlite3.connect(path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        if path != ":memory:":
            self._conn.execute("PRAGMA journal_mode=WAL")
        self._max_events = max_events
        self._max_alerts = max_alerts
        self._events: dict[str, deque[Event]] = {}
        self._alerts: dict[str, deque[Alert]] = {}
        self._dedup: dict[str, None] = {}
        self._schema()

    def _schema(self) -> None:
        """Cria as tabelas de casos e auditoria se nao existirem."""
        with self._conn:
            self._conn.execute("""
                CREATE TABLE IF NOT EXISTS cases (
                    id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, title TEXT NOT NULL,
                    severity TEXT NOT NULL, status TEXT NOT NULL, assignee TEXT,
                    alert_ids TEXT NOT NULL, notes TEXT NOT NULL,
                    created_at TEXT NOT NULL, updated_at TEXT NOT NULL,
                    sla_due_at TEXT NOT NULL)""")
            self._conn.execute("""
                CREATE TABLE IF NOT EXISTS audit (
                    seq INTEGER PRIMARY KEY AUTOINCREMENT, ts TEXT NOT NULL,
                    tenant_id TEXT NOT NULL, actor TEXT NOT NULL, action TEXT NOT NULL,
                    object TEXT NOT NULL, result TEXT NOT NULL,
                    prev_hash TEXT NOT NULL, hash TEXT NOT NULL)""")

    def add_event(self, event: Event) -> None:
        """Guarda o evento na janela em memoria do tenant."""
        bucket = self._events.get(event.tenant_id)
        if bucket is None:
            bucket = deque(maxlen=self._max_events)
            self._events[event.tenant_id] = bucket
        bucket.append(event)

    def events(self, tenant_id: str, limit: int = 100) -> list[dict[str, Any]]:
        """Lista os eventos recentes do tenant, mais novos primeiro."""
        bucket = self._events.get(tenant_id)
        if not bucket:
            return []
        return [{"id": e.id, "timestamp": e.timestamp.isoformat(), "source": e.source,
                 "fields": dict(e.fields)} for e in islice(reversed(bucket), limit)]

    def add_alert(self, alert: Alert) -> bool:
        """Persiste o alerta; devolve False se for duplicado pela dedup_key."""
        with self._lock:
            if alert.dedup_key:
                if alert.dedup_key in self._dedup:
                    return False
                self._dedup[alert.dedup_key] = None
                if len(self._dedup) > _MAX_DEDUP:
                    self._dedup.pop(next(iter(self._dedup)))
            bucket = self._alerts.get(alert.tenant_id)
            if bucket is None:
                bucket = deque(maxlen=self._max_alerts)
                self._alerts[alert.tenant_id] = bucket
            bucket.append(alert)
            return True

    def alerts(self, tenant_id: str, limit: int = 100) -> list[dict[str, Any]]:
        """Lista os alertas recentes do tenant, mais novos primeiro."""
        bucket = self._alerts.get(tenant_id)
        if not bucket:
            return []
        return [a.to_dict() for a in islice(reversed(bucket), limit)]

    @staticmethod
    def _case(row: sqlite3.Row) -> dict[str, Any]:
        return {
            "id": row["id"], "tenant_id": row["tenant_id"], "title": row["title"],
            "severity": row["severity"], "status": row["status"],
            "assignee": row["assignee"], "alert_ids": json.loads(row["alert_ids"]),
            "notes": json.loads(row["notes"]), "created_at": row["created_at"],
            "updated_at": row["updated_at"], "sla_due_at": row["sla_due_at"],
        }

    def create_case(self, tenant_id: str, title: str, severity: str,
                    alert_ids: list[str] | None = None,
                    assignee: str | None = None) -> dict[str, Any]:
        """Cria um caso com SLA calculado pela severidade."""
        now = utcnow()
        case_id = str(uuid.uuid4())
        due = (now + timedelta(hours=SLA_HOURS.get(severity, 24))).isoformat()
        with self._lock:
            self._conn.execute(
                "INSERT INTO cases VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                (case_id, tenant_id, title, severity, "open", assignee,
                 json.dumps(alert_ids or []), json.dumps([]),
                 now.isoformat(), now.isoformat(), due))
            self._conn.commit()
        return self.get_case(tenant_id, case_id) or {}

    def get_case(self, tenant_id: str, case_id: str) -> dict[str, Any] | None:
        """Le um caso do tenant; None se nao existir ou for de outro tenant."""
        row = self._conn.execute(
            "SELECT * FROM cases WHERE id=? AND tenant_id=?",
            (case_id, tenant_id)).fetchone()
        return self._case(row) if row else None

    def list_cases(self, tenant_id: str, limit: int = 100) -> list[dict[str, Any]]:
        """Lista os casos do tenant, mais recentes primeiro."""
        rows = self._conn.execute(
            "SELECT * FROM cases WHERE tenant_id=? ORDER BY created_at DESC LIMIT ?",
            (tenant_id, limit)).fetchall()
        return [self._case(row) for row in rows]

    def update_case(self, tenant_id: str, case_id: str, status: str | None = None,
                    assignee: str | None = None, note: str | None = None) -> dict[str, Any] | None:
        """Atualiza status, responsavel e/ou anota um caso."""
        case = self.get_case(tenant_id, case_id)
        if not case:
            return None
        now = utcnow().isoformat()
        notes = case["notes"]
        if note:
            notes.append({"at": now, "text": note})
        new_status = status or case["status"]
        new_assignee = assignee if assignee is not None else case["assignee"]
        with self._lock:
            self._conn.execute(
                "UPDATE cases SET status=?, assignee=?, notes=?, updated_at=? "
                "WHERE id=? AND tenant_id=?",
                (new_status, new_assignee, json.dumps(notes), now, case_id, tenant_id))
            self._conn.commit()
        return self.get_case(tenant_id, case_id)

    def audit(self, tenant_id: str, actor: str, action: str, obj: str,
              result: str = "ok") -> str:
        """Registra na trilha; cada linha carrega o hash da anterior."""
        with self._lock:
            row = self._conn.execute(
                "SELECT hash FROM audit ORDER BY seq DESC LIMIT 1").fetchone()
            prev = row["hash"] if row else "genesis"
            ts = utcnow().isoformat()
            payload = json.dumps([ts, tenant_id, actor, action, obj, result, prev],
                                 ensure_ascii=False)
            digest = hashlib.sha256(payload.encode()).hexdigest()
            self._conn.execute(
                "INSERT INTO audit (ts, tenant_id, actor, action, object, result, "
                "prev_hash, hash) VALUES (?,?,?,?,?,?,?,?)",
                (ts, tenant_id, actor, action, obj, result, prev, digest))
            self._conn.commit()
            return digest

    def audit_trail(self, tenant_id: str | None = None,
                    limit: int = 200) -> list[dict[str, Any]]:
        """Devolve a trilha de auditoria (opcionalmente filtrada por tenant)."""
        if tenant_id:
            rows = self._conn.execute(
                "SELECT * FROM audit WHERE tenant_id=? ORDER BY seq DESC LIMIT ?",
                (tenant_id, limit)).fetchall()
        else:
            rows = self._conn.execute(
                "SELECT * FROM audit ORDER BY seq DESC LIMIT ?", (limit,)).fetchall()
        return [dict(row) for row in rows]

    def verify_audit(self) -> bool:
        """Confere se a cadeia de hashes da trilha esta integra."""
        rows = self._conn.execute("SELECT * FROM audit ORDER BY seq").fetchall()
        prev = "genesis"
        for row in rows:
            payload = json.dumps(
                [row["ts"], row["tenant_id"], row["actor"], row["action"],
                 row["object"], row["result"], prev], ensure_ascii=False)
            if hashlib.sha256(payload.encode()).hexdigest() != row["hash"]:
                return False
            prev = row["hash"]
        return True
