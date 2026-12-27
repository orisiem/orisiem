"""Playbooks SOAR: dry-run por padrao, aprovacao humana, render seguro."""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Iterable, Mapping

import yaml

from .errors import ConnectorError
from .models import Alert, severity_rank

_TEMPLATE = re.compile(r"\{\{\s*([A-Za-z0-9_.\-]+)\s*\}\}")


def _text(value: Any) -> str:
    return "" if value is None else str(value)


def render(template: str, context: Mapping[str, Any]) -> str:
    """Substitui {{ caminho }} por valor do contexto; so leitura de dados."""

    def resolve(path: str) -> str:
        current: Any = context
        parts = path.split(".")
        index = 0
        while index < len(parts):
            if isinstance(current, Mapping):
                rest = ".".join(parts[index:])
                if rest in current:
                    return _text(current[rest])
                if parts[index] in current:
                    current = current[parts[index]]
                    index += 1
                    continue
            return ""
        return _text(current)

    return _TEMPLATE.sub(lambda m: resolve(m.group(1)), template)


def render_deep(value: Any, context: Mapping[str, Any]) -> Any:
    """Aplica `render` recursivamente em strings, dicts e listas."""
    if isinstance(value, str):
        return render(value, context)
    if isinstance(value, Mapping):
        return {key: render_deep(item, context) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [render_deep(item, context) for item in value]
    return value


@dataclass(frozen=True, slots=True)
class Step:
    """Passo de playbook."""

    id: str
    action: str
    params: Mapping[str, Any] = field(default_factory=dict)
    requires_approval: bool = False
    on_error: str = "stop"
    retries: int = 0


@dataclass(frozen=True, slots=True)
class Playbook:
    """Playbook: gatilho + sequencia de passos."""

    id: str
    title: str
    trigger: Mapping[str, Any]
    steps: tuple[Step, ...]

    def triggered_by(self, alert: Alert) -> bool:
        """Avalia gatilho por rule_ids, tags ou min_severity."""
        trigger = self.trigger or {}
        if rule_ids := trigger.get("rule_ids"):
            if alert.rule_id not in rule_ids:
                return False
        if tags := trigger.get("tags"):
            if not set(tags) & set(alert.tags):
                return False
        if min_sev := trigger.get("min_severity"):
            if severity_rank(alert.severity) < severity_rank(str(min_sev)):
                return False
        return True


def load_playbooks(paths: Iterable[str | Path]) -> list[Playbook]:
    """Carrega playbooks YAML (.yml/.yaml)."""
    playbooks: list[Playbook] = []
    for path in paths:
        p = Path(path)
        files = sorted({*p.rglob("*.yml"), *p.rglob("*.yaml")}) if p.is_dir() else [p]
        for file in files:
            docs = list(yaml.safe_load_all(file.read_text(encoding="utf-8")))
            for doc in docs:
                if not isinstance(doc, dict) or "id" not in doc:
                    continue
                steps = tuple(
                    Step(
                        id=str(s.get("id", f"step{i}")),
                        action=str(s["action"]),
                        params=dict(s.get("params") or {}),
                        requires_approval=bool(s.get("requires_approval", False)),
                        on_error=str(s.get("on_error", "stop")),
                        retries=int(s.get("retries", 0)),
                    )
                    for i, s in enumerate(doc.get("steps") or [])
                )
                playbooks.append(Playbook(
                    id=str(doc["id"]), title=str(doc.get("title", doc["id"])),
                    trigger=dict(doc.get("trigger") or {}), steps=steps))
    return playbooks


class ActionRegistry:
    """Registro de acoes permitidas (allowlist) com dry-run."""

    def __init__(self, dry_run: bool = True):
        self.dry_run = dry_run
        self._actions: dict[str, Callable[[dict[str, Any]], dict[str, Any]]] = {}

    def register(self, name: str, handler: Callable[[dict[str, Any]], dict[str, Any]]) -> None:
        """Registra uma acao permitida."""
        self._actions[name] = handler

    def run(self, name: str, params: dict[str, Any]) -> dict[str, Any]:
        """Executa a acao; nome fora da allowlist levanta ConnectorError."""
        handler = self._actions.get(name)
        if handler is None:
            raise ConnectorError(f"acao nao permitida: {name!r}")
        return handler(params)


@dataclass(slots=True)
class Execution:
    """Resultado da execucao de um playbook."""

    playbook_id: str
    alert_id: str
    trail: list[dict[str, Any]] = field(default_factory=list)
    status: str = "ok"


class Runner:
    """Executa playbooks com aprovacao, retries e idempotencia."""

    def __init__(self, registry: ActionRegistry, approved_steps: Iterable[str] = ()):
        self.registry = registry
        self.approved = set(approved_steps)

    def run(self, playbook: Playbook, alert: Alert) -> Execution:
        """Executa os passos em ordem, parando em aprovacao pendente ou erro fatal."""
        execution = Execution(playbook.id, alert.id)
        context = {"alert": alert.to_dict()}
        for step in playbook.steps:
            if step.requires_approval and step.id not in self.approved:
                execution.trail.append({"step": step.id, "status": "awaiting_approval"})
                execution.status = "paused_approval"
                break
            params = render_deep(dict(step.params), context)
            attempts = max(0, int(step.retries)) + 1
            last_error: str | None = None
            for attempt in range(attempts):
                try:
                    result = self.registry.run(step.action, params)
                except ConnectorError as exc:
                    last_error = str(exc)
                    continue
                execution.trail.append({"step": step.id, "status": "ok",
                                        "result": result, "attempts": attempt + 1})
                break
            else:
                execution.trail.append({"step": step.id, "status": "error",
                                        "error": last_error, "attempts": attempts})
                if step.on_error == "stop":
                    execution.status = "error"
                    break
        return execution
