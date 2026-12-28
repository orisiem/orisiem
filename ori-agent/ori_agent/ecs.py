"""Envelope canônico ORI-ECS v1: construção, truncamento e validação."""

from __future__ import annotations

import time
from datetime import datetime, timezone
from typing import Any

from .crypto import new_id
from .version import AGENT_VERSION, SCHEMA

REQUIRED_FIELDS = (
    "schema", "event_id", "ts", "tenant_id", "host_id",
    "agent_version", "seq", "category", "module", "action", "severity",
)

SEVERITY_MIN, SEVERITY_MAX = 0, 10
RAW_LIMIT_BYTES = 65536


class EventError(Exception):
    """Evento fora do contrato ORI-ECS v1."""


def now_iso(ts: float | None = None) -> str:
    dt = datetime.fromtimestamp(time.time() if ts is None else ts, tz=timezone.utc)
    return dt.strftime("%Y-%m-%dT%H:%M:%S.") + f"{dt.microsecond // 1000:03d}Z"


def truncate_raw(data: bytes | str | None, limit: int = RAW_LIMIT_BYTES) -> tuple[str, bool, int]:
    """Trunca o bruto em limit bytes. Retorna (texto, truncado, tamanho_original)."""
    if data is None:
        return "", False, 0
    raw = data.encode("utf-8", errors="replace") if isinstance(data, str) else bytes(data)
    original = len(raw)
    truncated = original > limit
    if truncated:
        raw = raw[:limit]
    return raw.decode("utf-8", errors="replace"), truncated, original


def build_event(
    *,
    tenant_id: str,
    host_id: str,
    seq: int,
    category: str,
    module: str,
    action: str,
    severity: int = 4,
    source: str = "local",
    outcome: str = "success",
    ts: float | None = None,
    host: dict | None = None,
    user: dict | None = None,
    process: dict | None = None,
    file: dict | None = None,
    network: dict | None = None,
    mitre: dict | None = None,
    raw: dict | None = None,
    labels: dict | None = None,
    policy_version: int = 0,
    correlation: dict | None = None,
    event_id: str | None = None,
) -> dict[str, Any]:
    """Monta um evento ORI-ECS v1 completo."""
    event_ts = time.time() if ts is None else float(ts)
    return {
        "schema": SCHEMA,
        "event_id": event_id or new_id(),
        "ts": now_iso(event_ts),
        "ts_epoch": round(event_ts, 3),
        "ts_ingest": now_iso(),
        "tenant_id": tenant_id,
        "host_id": host_id,
        "agent_version": AGENT_VERSION,
        "policy_version": int(policy_version),
        "seq": int(seq),
        "category": category,
        "module": module,
        "source": source,
        "action": action,
        "severity": int(severity),
        "outcome": outcome,
        "host": host or {},
        "user": user or {},
        "process": process or {},
        "file": file or {},
        "network": network or {},
        "mitre": mitre or {},
        "raw": raw or {"truncated": False, "bytes": 0},
        "labels": labels or {},
        "correlation": correlation,
    }


def validate_event(event: dict[str, Any]) -> None:
    """Valida o contrato mínimo. Lança EventError na primeira violação."""
    if not isinstance(event, dict):
        raise EventError("evento deve ser objeto")
    for field in REQUIRED_FIELDS:
        if field not in event:
            raise EventError(f"campo obrigatório ausente: {field}")
    if event["schema"] != SCHEMA:
        raise EventError(f"schema inválido: {event['schema']}")
    severity = event["severity"]
    if not isinstance(severity, int) or not (SEVERITY_MIN <= severity <= SEVERITY_MAX):
        raise EventError(f"severity fora de {SEVERITY_MIN}..{SEVERITY_MAX}: {severity!r}")
    for field in ("tenant_id", "host_id", "category", "module", "action"):
        if not str(event[field] or "").strip():
            raise EventError(f"campo vazio: {field}")
    if not isinstance(event["seq"], int) or event["seq"] < 0:
        raise EventError("seq deve ser inteiro não negativo")