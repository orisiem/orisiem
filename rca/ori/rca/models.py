"""Modelos de dados do motor de RCA do ORI SIEM. Somente biblioteca padrão."""
from __future__ import annotations

from dataclasses import dataclass, field, asdict
from datetime import datetime, timezone
from typing import Any

PIVOT_KINDS = ("user", "asset", "ip", "process")
ENTITY_KINDS = ("user", "asset", "ip", "process", "file", "domain", "cloud_resource")
SEVERITY_WEIGHT = {"info": 0.10, "low": 0.25, "medium": 0.50, "high": 0.75, "critical": 1.00}


def parse_ts(value: Any) -> datetime:
    """Aceita epoch (segundos ou milissegundos), ISO-8601 com 'Z' ou offset, ou datetime."""
    if isinstance(value, datetime):
        return value if value.tzinfo else value.replace(tzinfo=timezone.utc)
    if isinstance(value, (int, float)):
        v = float(value)
        if v > 1e11:  # milissegundos
            v /= 1000.0
        return datetime.fromtimestamp(v, tz=timezone.utc)
    if isinstance(value, str):
        txt = value.strip()
        if txt.endswith("Z"):
            txt = txt[:-1] + "+00:00"
        try:
            dt = datetime.fromisoformat(txt)
        except ValueError:
            dt = None
            for fmt in ("%Y-%m-%d %H:%M:%S", "%d/%m/%Y %H:%M:%S"):
                try:
                    dt = datetime.strptime(txt, fmt)
                    break
                except ValueError:
                    continue
            if dt is None:
                raise ValueError(f"timestamp inválido: {value!r}")
        return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
    raise TypeError(f"timestamp inválido: {value!r}")


def iso(dt: datetime) -> str:
    """Serializa em UTC com sufixo Z."""
    return dt.astimezone(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


@dataclass
class Entity:
    """Entidade envolvida em um evento (usuário, ativo, IP, processo, arquivo, domínio, nuvem)."""
    id: str
    kind: str
    value: str
    risk: float = 0.0
    first_seen: str = ""
    last_seen: str = ""
    attrs: dict[str, Any] = field(default_factory=dict)

    @staticmethod
    def make(kind: str, value: str, **attrs: Any) -> "Entity":
        """Constrói entidade com id canônico `kind:valor-normalizado`."""
        clean = str(value).strip()
        return Entity(id=f"{kind}:{clean.lower()}", kind=kind, value=clean, attrs=attrs)

    def to_dict(self) -> dict:
        return asdict(self)

    @classmethod
    def from_dict(cls, d: dict) -> "Entity":
        return cls(
            id=d["id"], kind=d["kind"], value=d["value"],
            risk=float(d.get("risk", 0.0)),
            first_seen=d.get("first_seen", ""), last_seen=d.get("last_seen", ""),
            attrs=dict(d.get("attrs") or {}),
        )


@dataclass
class TimelineEvent:
    """Evento normalizado usado pela linha do tempo e pelo grafo."""
    event_id: str
    ts: str
    source: str = ""
    summary: str = ""
    severity: str = "info"
    entities: list[Entity] = field(default_factory=list)
    mitre: list[str] = field(default_factory=list)
    tags: list[str] = field(default_factory=list)
    raw: dict[str, Any] = field(default_factory=dict)

    @property
    def when(self) -> datetime:
        return parse_ts(self.ts)

    def entity_ids(self) -> set[str]:
        return {e.id for e in self.entities}

    def to_dict(self) -> dict:
        d = asdict(self)
        d["when"] = iso(self.when)
        return d

    @classmethod
    def from_dict(cls, d: dict) -> "TimelineEvent":
        return cls(
            event_id=d["event_id"], ts=d["ts"],
            source=d.get("source", ""), summary=d.get("summary", ""),
            severity=d.get("severity", "info"),
            entities=[Entity.from_dict(x) if isinstance(x, dict) else x for x in d.get("entities", [])],
            mitre=list(d.get("mitre", [])), tags=list(d.get("tags", [])),
            raw=dict(d.get("raw") or {}),
        )
