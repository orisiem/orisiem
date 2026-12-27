"""Modelos centrais: Event, Alert, Case e utilidades de tempo."""
from __future__ import annotations

import hashlib
import json
import uuid
from dataclasses import dataclass, field, replace
from datetime import datetime, timedelta, timezone
from typing import Any, Mapping

SEVERITIES: tuple[str, ...] = ("info", "low", "medium", "high", "critical")


def utcnow() -> datetime:
    """Agora em UTC."""
    return datetime.now(timezone.utc)


def severity_rank(name: str) -> int:
    """Indice da severidade (0=info ... 4=critical); desconhecida vale low."""
    try:
        return SEVERITIES.index(str(name).lower())
    except ValueError:
        return 1


def parse_timestamp(value: Any) -> datetime:
    """Converte datetime, epoch (s/ms/us/ns), ISO-8601 ou syslog em datetime UTC.

    Syslog RFC 3164 sem ano (``Dec 25 21:00:00``) recebe o ano corrente; se a
    data resultar no futuro, usa o ano anterior (virada de ano).
    """
    if isinstance(value, datetime):
        return value if value.tzinfo else value.replace(tzinfo=timezone.utc)
    if isinstance(value, bool):
        return utcnow()
    if isinstance(value, (int, float)):
        number = float(value)
        if number > 1e17:
            number /= 1e9
        elif number > 1e14:
            number /= 1e6
        elif number > 1e11:
            number /= 1e3
        try:
            return datetime.fromtimestamp(number, tz=timezone.utc)
        except (OverflowError, OSError, ValueError):
            return utcnow()
    if isinstance(value, str) and value.strip():
        text = value.strip()
        try:
            parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
            return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)
        except ValueError:
            pass
        for fmt in ("%b %d %H:%M:%S", "%d/%b/%Y:%H:%M:%S %z"):
            try:
                parsed = datetime.strptime(text, fmt)
            except ValueError:
                continue
            if fmt == "%b %d %H:%M:%S":
                now = utcnow()
                parsed = parsed.replace(year=now.year, tzinfo=timezone.utc)
                if parsed > now + timedelta(days=1):
                    parsed = parsed.replace(year=now.year - 1)
            return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)
    return utcnow()


def flatten(data: Any, prefix: str = "") -> dict[str, Any]:
    """Achata dicts aninhados em chaves pontuadas; listas e escalares ficam intactos."""
    out: dict[str, Any] = {}
    if isinstance(data, Mapping):
        for key, value in data.items():
            name = f"{prefix}.{key}" if prefix else str(key)
            if isinstance(value, Mapping) and value:
                out.update(flatten(value, name))
            else:
                out[name] = value
    elif prefix:
        out[prefix] = data
    return out


@dataclass(frozen=True, slots=True)
class Event:
    """Evento normalizado: campos pontuados, instante, origem e tenant."""

    fields: Mapping[str, Any]
    timestamp: datetime = field(default_factory=utcnow)
    source: str = "unknown"
    id: str = field(default_factory=lambda: uuid.uuid4().hex[:16])
    tenant_id: str = ""
    raw_ref: str = ""

    def get(self, name: str, default: Any = None) -> Any:
        """Le um campo pontuado do evento."""
        return self.fields.get(name, default)

    def fingerprint(self) -> str:
        """Hash estavel dos campos, para deduplicacao."""
        blob = json.dumps(self.fields, sort_keys=True, default=str)
        return hashlib.sha256(blob.encode()).hexdigest()[:16]

    def with_fields(self, fields: Mapping[str, Any]) -> "Event":
        """Devolve copia do evento com novos campos."""
        return replace(self, fields=fields)


@dataclass(frozen=True, slots=True)
class Alert:
    """Alerta de deteccao, correlacao ou CTI."""

    rule_id: str
    title: str
    severity: str
    event_ids: tuple[str, ...]
    tenant_id: str = ""
    group: Mapping[str, Any] = field(default_factory=dict)
    tags: tuple[str, ...] = ()
    description: str = ""
    context: Mapping[str, Any] = field(default_factory=dict)
    created_at: datetime = field(default_factory=utcnow)
    kind: str = "detection"
    score: int = 0
    band: str = ""
    dedup_key: str = ""
    id: str = field(default_factory=lambda: "al-" + uuid.uuid4().hex[:12])

    def to_dict(self) -> dict[str, Any]:
        """Serializa o alerta para JSON."""
        return {
            "id": self.id,
            "rule_id": self.rule_id,
            "title": self.title,
            "severity": self.severity,
            "kind": self.kind,
            "tenant_id": self.tenant_id,
            "event_ids": list(self.event_ids),
            "group": dict(self.group),
            "tags": list(self.tags),
            "description": self.description,
            "context": dict(self.context),
            "created_at": self.created_at.isoformat(),
            "score": self.score,
            "band": self.band,
        }


@dataclass(slots=True)
class Case:
    """Caso investigativo com SLA."""

    id: str
    tenant_id: str
    title: str
    severity: str
    status: str = "open"
    assignee: str | None = None
    alert_ids: list[str] = field(default_factory=list)
    notes: list[dict[str, Any]] = field(default_factory=list)
    created_at: str = ""
    updated_at: str = ""
    sla_due_at: str = ""
