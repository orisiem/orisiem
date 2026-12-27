"""ORI SIEM — modelo canônico mínimo compartilhado pelos módulos de análise."""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Optional

ENTITY_TYPES = ("host", "user", "ip", "process", "hash", "email", "domain", "cloud_resource")

SEVERITY_ORDER = ("informational", "low", "medium", "high", "critical")
SEVERITY_RANK = {name: idx for idx, name in enumerate(SEVERITY_ORDER)}
SEVERITY_WEIGHT = {
    "informational": 0.10,
    "low": 0.25,
    "medium": 0.50,
    "high": 0.80,
    "critical": 1.00,
}
CRITICALITY_WEIGHT = {"low": 0.80, "standard": 1.00, "high": 1.25, "critical": 1.50}


def parse_ts(value) -> datetime:
    """Converte ISO-8601 (com 'Z' ou offset) ou datetime para UTC."""
    if isinstance(value, datetime):
        dt = value
    else:
        text = str(value).strip()
        if text.endswith("Z"):
            text = text[:-1] + "+00:00"
        dt = datetime.fromisoformat(text)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def iso(dt: datetime) -> str:
    """Formata datetime em ISO-8601 UTC com sufixo Z."""
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


@dataclass(frozen=True)
class EntityRef:
    entity_type: str
    entity_id: str

    def __post_init__(self):
        if self.entity_type not in ENTITY_TYPES:
            raise ValueError(f"tipo de entidade desconhecido: {self.entity_type!r}")

    @property
    def key(self) -> str:
        return f"{self.entity_type}:{self.entity_id}"


def _parse_refs(items) -> list[EntityRef]:
    refs: list[EntityRef] = []
    for item in items or []:
        if isinstance(item, EntityRef):
            refs.append(item)
        elif isinstance(item, str):
            etype, _, eid = item.partition(":")
            refs.append(EntityRef(etype, eid))
        else:
            refs.append(EntityRef(item["entity_type"], item["entity_id"]))
    return refs


@dataclass
class Entity:
    entity_type: str
    entity_id: str
    name: str = ""
    criticality: str = "standard"
    attributes: dict[str, Any] = field(default_factory=dict)

    @property
    def ref(self) -> EntityRef:
        return EntityRef(self.entity_type, self.entity_id)

    @property
    def key(self) -> str:
        return f"{self.entity_type}:{self.entity_id}"

    @classmethod
    def from_dict(cls, data: dict) -> "Entity":
        return cls(
            entity_type=data["entity_type"],
            entity_id=data["entity_id"],
            name=data.get("name", ""),
            criticality=data.get("criticality", "standard"),
            attributes=dict(data.get("attributes", {})),
        )


@dataclass
class Signal:
    signal_id: str
    ts: datetime
    title: str
    severity: str
    entities: list[EntityRef] = field(default_factory=list)
    rule_id: str = ""
    source: str = ""
    mitre_tactic: str = ""
    mitre_technique: str = ""
    confidence: float = 0.6
    weight: float = 1.0
    detail: dict[str, Any] = field(default_factory=dict)

    @property
    def severity_weight(self) -> float:
        return SEVERITY_WEIGHT[self.severity]

    @classmethod
    def from_dict(cls, data: dict) -> "Signal":
        severity = data["severity"]
        if severity not in SEVERITY_WEIGHT:
            raise ValueError(f"severidade desconhecida: {severity!r}")
        return cls(
            signal_id=data["signal_id"],
            ts=parse_ts(data["ts"]),
            title=data["title"],
            severity=severity,
            entities=_parse_refs(data.get("entities", [])),
            rule_id=data.get("rule_id", ""),
            source=data.get("source", ""),
            mitre_tactic=data.get("mitre_tactic", ""),
            mitre_technique=data.get("mitre_technique", ""),
            confidence=float(data.get("confidence", 0.6)),
            weight=float(data.get("weight", 1.0)),
            detail=dict(data.get("detail", {})),
        )


@dataclass
class ContextEvent:
    event_id: str
    ts: datetime
    summary: str
    dataset: str = ""
    entities: list[EntityRef] = field(default_factory=list)
    fields: dict[str, Any] = field(default_factory=dict)

    @classmethod
    def from_dict(cls, data: dict) -> "ContextEvent":
        return cls(
            event_id=data["event_id"],
            ts=parse_ts(data["ts"]),
            summary=data.get("summary", data["event_id"]),
            dataset=data.get("dataset", ""),
            entities=_parse_refs(data.get("entities", [])),
            fields=dict(data.get("fields", {})),
        )


@dataclass
class AnalystNote:
    note_id: str
    ts: datetime
    author: str
    text: str
    entities: list[EntityRef] = field(default_factory=list)

    @classmethod
    def from_dict(cls, data: dict) -> "AnalystNote":
        return cls(
            note_id=data["note_id"],
            ts=parse_ts(data["ts"]),
            author=data.get("author", ""),
            text=data.get("text", ""),
            entities=_parse_refs(data.get("entities", [])),
        )


@dataclass
class Hypothesis:
    """Hipótese de caça: texto livre + técnica opcional + entidades de interesse."""

    text: str
    technique: str = ""
    tactic: str = ""
    entities: list[EntityRef] = field(default_factory=list)
    window_minutes: int = 1440
    datasets: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "text": self.text,
            "technique": self.technique,
            "tactic": self.tactic,
            "entities": [r.key for r in self.entities],
            "window_minutes": self.window_minutes,
            "datasets": list(self.datasets),
        }