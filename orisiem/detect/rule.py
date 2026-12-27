"""Modelo de regra e carregador YAML."""
from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable

import yaml

from ..errors import RuleError
from ..models import Alert, Event
from .condition import evaluate
from .operators import match_value


def match_selection(fields: dict[str, Any], selection: Any) -> bool:
    """Avalia uma selecao: dict = AND entre campos; lista = OR entre mapas."""
    if isinstance(selection, (list, tuple)):
        return any(match_selection(fields, item) for item in selection)
    if not isinstance(selection, dict):
        raise RuleError(f"selecao invalida: {selection!r}")
    for spec, expected in selection.items():
        name, _, op = str(spec).partition("|")
        if "|" in op:
            raise RuleError(f"apenas um modificador por campo: {spec!r}")
        if not match_value(fields.get(name), expected, op or "eq"):
            return False
    return True


@dataclass(frozen=True, slots=True)
class Rule:
    """Regra de deteccao ou de correlacao."""

    id: str
    title: str
    level: str = "medium"
    description: str = ""
    logsource: dict[str, Any] = field(default_factory=dict)
    detection: dict[str, Any] = field(default_factory=dict)
    tags: tuple[str, ...] = ()
    correlation: dict[str, Any] | None = None
    false_positives: tuple[str, ...] = ()
    alert: bool = False
    enabled: bool = True

    @property
    def is_correlation(self) -> bool:
        """True se a regra e de correlacao temporal."""
        return bool(self.correlation)

    def matches_logsource(self, event: Event) -> bool:
        """Confere os campos de logsource, quando presentes no evento."""
        for key, expected in self.logsource.items():
            actual = event.get(f"logsource.{key}") or event.get(key)
            if actual is not None and not match_value(actual, expected, "eq"):
                return False
        return True

    def matches(self, event: Event) -> bool:
        """True se a regra (nao-corr.) casa com o evento."""
        if self.is_correlation or not self.enabled or not self.matches_logsource(event):
            return False
        selections = {
            name: match_selection(event.fields, sel)
            for name, sel in self.detection.items()
            if name != "condition"
        }
        return evaluate(str(self.detection.get("condition", "")), selections)

    def alert_for(self, event: Event) -> Alert:
        """Monta o alerta de deteccao para o evento."""
        return Alert(
            rule_id=self.id,
            title=self.title,
            severity=self.level,
            event_ids=(event.id,),
            tenant_id=event.tenant_id,
            tags=self.tags,
            description=self.description,
            context={
                "user.name": event.get("user.name"),
                "source.ip": event.get("source.ip"),
                "host.name": event.get("host.name"),
                "event.action": event.get("event.action"),
            },
            created_at=event.timestamp,
            kind="detection",
        )

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "Rule":
        """Valida e constroi a regra a partir do YAML."""
        if not isinstance(data, dict) or "id" not in data or "title" not in data:
            raise RuleError(f"regra sem id/title: {str(data)[:120]}")
        detection = data.get("detection") or {}
        if not data.get("correlation") and "condition" not in detection:
            raise RuleError(f"regra {data['id']}: detection.condition ausente")
        level = str(data.get("level", "medium")).lower()
        return cls(
            id=str(data["id"]),
            title=str(data["title"]),
            level=level,
            description=str(data.get("description", "")),
            logsource=dict(data.get("logsource") or {}),
            detection=dict(detection),
            tags=tuple(str(t) for t in (data.get("tags") or [])),
            correlation=data.get("correlation") or None,
            false_positives=tuple(str(t) for t in (data.get("falsepositives") or [])),
            alert=bool(data.get("alert")) or level in ("high", "critical"),
            enabled=bool(data.get("enabled", True)),
        )


def load_rules(paths: Iterable[str | Path]) -> list[Rule]:
    """Carrega regras de arquivos/diretorios (.yml e .yaml), recusando id duplicado."""
    rules: list[Rule] = []
    seen: set[str] = set()
    for path in paths:
        p = Path(path)
        files = sorted({*p.rglob("*.yml"), *p.rglob("*.yaml")}) if p.is_dir() else [p]
        for file in files:
            try:
                docs = list(yaml.safe_load_all(file.read_text(encoding="utf-8")))
            except yaml.YAMLError as exc:
                raise RuleError(f"{file}: YAML invalido: {exc}") from exc
            for doc in docs:
                if not isinstance(doc, dict) or "id" not in doc:
                    continue
                rule = Rule.from_dict(doc)
                if rule.id in seen:
                    raise RuleError(f"id de regra duplicado: {rule.id} ({file})")
                seen.add(rule.id)
                rules.append(rule)
    return rules
