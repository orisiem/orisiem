"""Persistência em SQLite (biblioteca padrão) com isolamento por tenant."""
from __future__ import annotations

import json
import sqlite3
from typing import Any, Iterable

from .audit import append_audit, verify_chain
from .errors import NotFoundError

# Colunas que guardam JSON serializado e devem voltar como objeto Python.
JSON_COLUMNS: tuple[str, ...] = ("hunting_ref", "indicators")

DDL = """
CREATE TABLE IF NOT EXISTS tenants (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS protected_assets (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    asset_type TEXT NOT NULL,
    value TEXT NOT NULL,
    label TEXT,
    criticality TEXT NOT NULL DEFAULT 'media',
    active INTEGER NOT NULL DEFAULT 1,
    notes TEXT,
    created_at TEXT NOT NULL,
    UNIQUE (tenant_id, asset_type, value)
);
CREATE TABLE IF NOT EXISTS findings (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    finding_type TEXT NOT NULL,
    title TEXT NOT NULL,
    description TEXT,
    source TEXT,
    source_url TEXT,
    asset_id TEXT,
    severity TEXT NOT NULL,
    confidence TEXT NOT NULL,
    score REAL NOT NULL DEFAULT 0,
    origin TEXT NOT NULL DEFAULT 'monitoramento',
    hunting_ref TEXT,
    indicators TEXT,
    personal_data INTEGER NOT NULL DEFAULT 0,
    created_by TEXT,
    created_at TEXT NOT NULL,
    notes TEXT
);
CREATE TABLE IF NOT EXISTS evidence_items (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    finding_id TEXT NOT NULL,
    kind TEXT NOT NULL,
    value TEXT,
    sha256 TEXT,
    captured_at TEXT,
    source_url TEXT,
    contains_personal_data INTEGER NOT NULL DEFAULT 0,
    description TEXT
);
CREATE TABLE IF NOT EXISTS channels (
    id TEXT PRIMARY KEY,
    platform_type TEXT NOT NULL,
    platform_name TEXT NOT NULL,
    channel_kind TEXT NOT NULL,
    contact TEXT NOT NULL,
    policy_basis TEXT,
    sla_first_response_hours INTEGER NOT NULL DEFAULT 24,
    sla_resolution_hours INTEGER NOT NULL DEFAULT 72,
    escalation_path TEXT,
    official INTEGER NOT NULL DEFAULT 1,
    notes TEXT
);
CREATE TABLE IF NOT EXISTS cases (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    finding_id TEXT NOT NULL,
    channel_id TEXT,
    status TEXT NOT NULL,
    priority TEXT,
    origin TEXT NOT NULL DEFAULT 'manual',
    hunting_ref TEXT,
    recurrence_of TEXT,
    requested_by TEXT,
    approved_by TEXT,
    approved_at TEXT,
    package_hash TEXT,
    package_path TEXT,
    submitted_at TEXT,
    first_response_due TEXT,
    resolution_due TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    closed_at TEXT,
    notes TEXT
);
CREATE TABLE IF NOT EXISTS case_events (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    case_id TEXT NOT NULL,
    from_status TEXT,
    to_status TEXT NOT NULL,
    actor TEXT NOT NULL,
    reason TEXT,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS approvals (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    case_id TEXT NOT NULL,
    approver TEXT NOT NULL,
    approver_role TEXT NOT NULL,
    decision TEXT NOT NULL,
    justification TEXT,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS audit_log (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    ts TEXT NOT NULL,
    actor TEXT NOT NULL,
    action TEXT NOT NULL,
    tenant_id TEXT,
    entity TEXT NOT NULL,
    entity_id TEXT,
    payload TEXT,
    prev_hash TEXT NOT NULL,
    hash TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_cases_tenant_status ON cases (tenant_id, status);
CREATE INDEX IF NOT EXISTS idx_findings_tenant ON findings (tenant_id);
CREATE INDEX IF NOT EXISTS idx_evidence_finding ON evidence_items (finding_id);
CREATE INDEX IF NOT EXISTS idx_events_case ON case_events (case_id);
"""


def _encode(value: Any) -> Any:
    """Serializa listas/dicts para JSON antes de gravar."""
    if isinstance(value, (list, dict)):
        return json.dumps(value, ensure_ascii=False)
    return value


def _decode_row(row: sqlite3.Row | None) -> dict[str, Any] | None:
    """Converte a linha em dict e decodifica as colunas JSON conhecidas."""
    if row is None:
        return None
    data = dict(row)
    for col in JSON_COLUMNS:
        raw = data.get(col)
        if isinstance(raw, str) and raw:
            try:
                data[col] = json.loads(raw)
            except (ValueError, TypeError):
                pass
    return data


class Store:
    """Camada de persistência genérica para as entidades do módulo."""

    def __init__(self, path: str = ":memory:") -> None:
        self.path = path
        self.conn = sqlite3.connect(path)
        self.conn.row_factory = sqlite3.Row
        self.conn.execute("PRAGMA foreign_keys = ON")
        self.conn.executescript(DDL)
        self.conn.commit()

    # ---- utilidades genéricas -------------------------------------------------
    def commit(self) -> None:
        self.conn.commit()

    def close(self) -> None:
        self.conn.close()

    def insert(self, table: str, row: dict[str, Any]) -> None:
        data = {k: _encode(v) for k, v in row.items()}
        cols = ", ".join(data.keys())
        marks = ", ".join("?" for _ in data)
        self.conn.execute(f"INSERT INTO {table} ({cols}) VALUES ({marks})", tuple(data.values()))

    def update(self, table: str, id_field: str, id_value: str, fields: dict[str, Any]) -> None:
        if not fields:
            return
        data = {k: _encode(v) for k, v in fields.items()}
        sets = ", ".join(f"{k} = ?" for k in data)
        self.conn.execute(
            f"UPDATE {table} SET {sets} WHERE {id_field} = ?", (*data.values(), id_value)
        )

    def get(self, table: str, row_id: str) -> dict[str, Any] | None:
        row = self.conn.execute(f"SELECT * FROM {table} WHERE id = ?", (row_id,)).fetchone()
        return _decode_row(row)

    def require(self, table: str, row_id: str, label: str = "registro") -> dict[str, Any]:
        row = self.get(table, row_id)
        if row is None:
            raise NotFoundError(f"{label} não encontrado(a): {row_id}")
        return row

    def query(self, sql: str, params: Iterable[Any] = ()) -> list[dict[str, Any]]:
        rows = self.conn.execute(sql, tuple(params)).fetchall()
        return [decoded for decoded in (_decode_row(r) for r in rows) if decoded is not None]

    def one(self, sql: str, params: Iterable[Any] = ()) -> dict[str, Any] | None:
        row = self.conn.execute(sql, tuple(params)).fetchone()
        return _decode_row(row)

    # ---- auditoria -------------------------------------------------------------
    def audit(
        self,
        *,
        actor: str,
        action: str,
        entity: str,
        entity_id: str | None = None,
        tenant_id: str | None = None,
        payload: dict[str, Any] | None = None,
    ) -> str:
        return append_audit(
            self.conn,
            actor=actor,
            action=action,
            entity=entity,
            entity_id=entity_id,
            tenant_id=tenant_id,
            payload=payload,
        )

    def verify_audit(self) -> dict[str, Any]:
        return verify_chain(self.conn)

    def audit_trail(self, tenant_id: str | None = None, limit: int = 200) -> list[dict[str, Any]]:
        if tenant_id:
            return self.query(
                "SELECT * FROM audit_log WHERE tenant_id = ? ORDER BY seq DESC LIMIT ?",
                (tenant_id, limit),
            )
        return self.query("SELECT * FROM audit_log ORDER BY seq DESC LIMIT ?", (limit,))