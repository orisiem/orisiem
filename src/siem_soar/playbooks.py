"""Playbooks SOAR em YAML: gatilho, passos, aprovação e trilha.

Formato:
    id: pb-bruteforce
    name: Resposta a força bruta
    trigger: {rule_ids: [corr-bruteforce], min_severity: high}
    steps:
      - id: enriquecer
        action: enrich.ip
        params: {ip: "{{ alert.context.source.ip }}"}
      - id: bloquear
        action: firewall.block_ip
        requires_approval: true
        when: "alert.severity in [high, critical]"
        on_error: stop        # stop | continue
        retries: 0            # 0..5
        rollback: {action: firewall.unblock_ip, params: {ip: "{{ alert.context.source.ip }}"}}
        params: {ip: "{{ alert.context.source.ip }}", minutes: 60}

Segurança (fail-closed):
* Ação destrutiva (``DESTRUCTIVE_ACTIONS`` ou conector com
  ``destructive = True``) exige aprovação humana mesmo se o YAML
  omitir/zerar ``requires_approval`` — autor do playbook não desliga.
* Aprovação é de uso único por executor: ``approved_steps`` aceita
  ``passo``, ``playbook/passo`` ou ``playbook/passo/alerta``; a forma
  vinculada ao alerta (ou o objeto :class:`Approval`, com aprovador e
  validade) é a recomendada. Reusar a mesma aprovação p/ outro
  alerta/playbook pausa de novo em ``awaiting_approval``.
* Validação estrita no carregamento: tipos errados (ex.:
  ``requires_approval: "false"``, ``on_error: stop!``, retries
  absurdo, id de passo duplicado) recusam o playbook inteiro.
* Retomada idempotente: passo já concluído p/ (playbook, alerta)
  não repete (ticket/notificação não duplicam ao aprovar e retomar);
  ``allow_replay=True`` força repetição consciente.
* Falha com ``on_error: stop`` desfaz (rollback) os passos já
  concluídos que declaram ``rollback`` ou cujo conector expõe
  ``rollback(params, result)``, em ordem inversa.
* Trilha de auditoria por passo: horários, duração, params
  sanitizados (segredo nunca entra), escopo da aprovação e dry-run.
  Conector recebe só o resumo mínimo do alerta em ``params["alert"]``;
  campo extra só entra se o playbook pedir via template.

Template ``{{ caminho.pontilhado }}`` é resolvido por busca em
dicionário (sem eval). ``when`` aceita comparações simples ligadas
por ``and``: ``campo == valor``, ``!=``, ``>=``, ``in [a, b]``.
"""
from __future__ import annotations

import re
import time
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable

import yaml

from .models import SEVERITIES, Alert, severity_rank

_TEMPLATE = re.compile(r"\{\{\s*([\w.]+)\s*\}\}")
_WHEN = re.compile(r"^([\w.]+)\s*(==|!=|>=|<=|>|<|in)\s*(.+)$")
_ID_RE = re.compile(r"^[\w][\w.\-]*$")
_SECRET_KEY = re.compile(
    r"(token|secret|password|passwd|api[_-]?key|authorization|credential|private[_-]?key)",
    re.IGNORECASE)

# Ações que alteram o ambiente de forma destrutiva/contenção: aprovação
# humana obrigatória independente do YAML. Conector customizado marca
# ``destructive = True`` p/ entrar na mesma regra.
DESTRUCTIVE_ACTIONS = frozenset({
    "firewall.block_ip", "firewall.block_domain", "firewall.unblock_ip", "host.isolate",
    "host.quarantine", "iam.disable_user", "iam.disable_access_key",
    "identity.disable_user", "account.disable", "user.disable",
    "email.quarantine", "email.delete", "file.delete", "host.shutdown",
    "session.revoke_all", "key.revoke",
})

MAX_RETRIES = 5
MAX_STEPS = 100


class PlaybookError(ValueError):
    """Erro de validação ou execução de playbook."""


def _now() -> datetime:
    return datetime.now(timezone.utc)


def sanitize_params(value: Any, _depth: int = 0) -> Any:
    """Cópia p/ auditoria/arquivo sem segredos e com tamanho limitado."""
    if _depth > 6:
        return "[profundidade excedida]"
    if isinstance(value, dict):
        out: dict[str, Any] = {}
        for key, item in list(value.items())[:50]:
            name = str(key)
            out[name] = "[redigido]" if _SECRET_KEY.search(name) \
                else sanitize_params(item, _depth + 1)
        return out
    if isinstance(value, (list, tuple)):
        return [sanitize_params(v, _depth + 1) for v in list(value)[:50]]
    if isinstance(value, str):
        return value if len(value) <= 500 else value[:500] + "…[truncado]"
    if isinstance(value, (int, float, bool)) or value is None:
        return value
    return str(value)[:500]


def _lookup(context: dict[str, Any], dotted: str) -> Any:
    # chaves podem conter pontos (ex.: alert.context."source.ip"):
    # tenta o casamento mais longo a cada nível.
    """Busca caminho pontilhado em dicts aninhados, casando a chave mais longa a cada nível (chaves com pontos)."""
    node: Any = context
    parts = dotted.split(".")
    while parts:
        if not isinstance(node, dict):
            return None
        for size in range(len(parts), 0, -1):
            key = ".".join(parts[:size])
            if key in node:
                node, parts = node[key], parts[size:]
                break
        else:
            return None
    return node


def render(value: Any, context: dict[str, Any]) -> Any:
    """Resolve templates {{ caminho }} em valores/dicts/listas sem eval, preservando o tipo se for só o template."""
    if isinstance(value, dict):
        return {k: render(v, context) for k, v in value.items()}
    if isinstance(value, list):
        return [render(v, context) for v in value]
    if not isinstance(value, str):
        return value
    whole = _TEMPLATE.fullmatch(value.strip())
    if whole:  # preserva tipo (int, dict...) quando é só o template
        return _lookup(context, whole.group(1))
    return _TEMPLATE.sub(lambda m: str(_lookup(context, m.group(1)) or ""), value)


def eval_when(expression: str | None, context: dict[str, Any]) -> bool:
    """Avalia expressão when (comparações ligadas por and, severidade por rank); vazia é True.

    Severidade desconhecida comparada com severidade válida é erro
    (fail-closed), nunca rank silencioso que libere/bloqueie passo.
    """
    if not expression:
        return True
    if not isinstance(expression, str) or len(expression) > 500:
        raise PlaybookError("cláusula when inválida (tipo/tamanho)")
    clauses = re.split(r"\s+and\s+", expression.strip())
    if len(clauses) > 10:
        raise PlaybookError("cláusula when com condições demais")
    for clause in clauses:
        m = _WHEN.match(clause.strip())
        if not m:
            raise PlaybookError(f"cláusula when inválida: {clause!r}")
        field_name, op, raw = m.groups()
        actual = _lookup(context, field_name)
        raw = raw.strip().strip("'\"")
        if op == "in":
            options = [o.strip().strip("'\"") for o in raw.strip("[]").split(",")]
            if str(actual) not in options:
                return False
        elif op in (">=", "<=", ">", "<"):
            try:
                a, b = float(actual), float(raw)  # type: ignore[arg-type]
            except (TypeError, ValueError):
                if raw.lower() not in SEVERITIES \
                        or str(actual).lower() not in SEVERITIES:
                    raise PlaybookError(
                        f"when: comparação não numérica/severidade inválida: {clause!r}")
                a, b = float(severity_rank(str(actual))), float(severity_rank(raw))
            if not {">=": a >= b, "<=": a <= b, ">": a > b, "<": a < b}[op]:
                return False
        elif op == "==":
            if str(actual).lower() != raw.lower():
                return False
        elif str(actual).lower() == raw.lower():  # !=
            return False
    return True


@dataclass(frozen=True)
class Approval:
    """Aprovação humana vinculada a playbook+passo+alerta, com validade.

    ``approver`` é obrigatório (quem aprovou entra na auditoria);
    ``expires_at`` vencido não aprova. Uso único por executor.
    """
    playbook_id: str
    step_id: str
    alert_id: str
    approver: str
    reason: str = ""
    expires_at: datetime | None = None

    def __post_init__(self) -> None:
        if not str(self.approver).strip():
            raise PlaybookError("aprovação exige aprovador identificado")
        for name in ("playbook_id", "step_id", "alert_id"):
            if not str(getattr(self, name)).strip():
                raise PlaybookError(f"aprovação exige {name}")

    def valid_for(self, playbook_id: str, step_id: str, alert_id: str,
                  now: datetime | None = None) -> bool:
        """True se vínculo confere e não venceu."""
        if (self.playbook_id, self.step_id, self.alert_id) != \
                (playbook_id, step_id, alert_id):
            return False
        if self.expires_at is not None:
            expiry = self.expires_at if self.expires_at.tzinfo \
                else self.expires_at.replace(tzinfo=timezone.utc)
            if (now or _now()) > expiry:
                return False
        return True


def _validate_step(playbook_id: str, step: Any, seen: set[str]) -> None:
    """Validação estrita de um passo; qualquer desvio recusa o playbook."""
    if not isinstance(step, dict):
        raise PlaybookError(f"{playbook_id}: passo não é mapa: {step!r}")
    action = step.get("action")
    if not isinstance(action, str) or not _ID_RE.match(action):
        raise PlaybookError(f"{playbook_id}: passo sem action válida: {step!r}")
    step_id = step.get("id", action)
    if not isinstance(step_id, str) or not _ID_RE.match(step_id):
        raise PlaybookError(f"{playbook_id}: id de passo inválido: {step_id!r}")
    if step_id in seen:
        # id duplicado faria uma aprovação liberar dois passos.
        raise PlaybookError(f"{playbook_id}: id de passo duplicado: {step_id}")
    seen.add(step_id)
    if "requires_approval" in step and not isinstance(step["requires_approval"], bool):
        raise PlaybookError(
            f"{playbook_id}/{step_id}: requires_approval deve ser true/false")
    if step.get("on_error", "stop") not in ("stop", "continue"):
        raise PlaybookError(f"{playbook_id}/{step_id}: on_error deve ser stop|continue")
    retries = step.get("retries", 0)
    if isinstance(retries, bool) or not isinstance(retries, int) \
            or not 0 <= retries <= MAX_RETRIES:
        raise PlaybookError(
            f"{playbook_id}/{step_id}: retries deve ser inteiro 0..{MAX_RETRIES}")
    if "params" in step and not isinstance(step["params"], dict):
        raise PlaybookError(f"{playbook_id}/{step_id}: params deve ser mapa")
    if "when" in step and not isinstance(step["when"], str):
        raise PlaybookError(f"{playbook_id}/{step_id}: when deve ser texto")
    rollback = step.get("rollback")
    if rollback is not None:
        if isinstance(rollback, str):
            if not _ID_RE.match(rollback):
                raise PlaybookError(f"{playbook_id}/{step_id}: rollback inválido")
        elif isinstance(rollback, dict):
            if not isinstance(rollback.get("action"), str) \
                    or not _ID_RE.match(rollback["action"]):
                raise PlaybookError(f"{playbook_id}/{step_id}: rollback sem action")
            if "params" in rollback and not isinstance(rollback["params"], dict):
                raise PlaybookError(f"{playbook_id}/{step_id}: rollback.params deve ser mapa")
        else:
            raise PlaybookError(f"{playbook_id}/{step_id}: rollback inválido")


@dataclass
class Playbook:
    """Playbook SOAR: gatilho (regras/tags/severidade mínima) e passos ordenados."""
    id: str
    name: str
    trigger: dict[str, Any] = field(default_factory=dict)
    steps: list[dict[str, Any]] = field(default_factory=list)
    description: str = ""

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "Playbook":
        """Valida e constrói Playbook de dict YAML (estrito, fail-closed)."""
        if not isinstance(data, dict) or "id" not in data or "steps" not in data:
            raise PlaybookError(f"playbook sem id/steps: {str(data)[:120]}")
        playbook_id = data["id"]
        if not isinstance(playbook_id, str) or not _ID_RE.match(playbook_id):
            raise PlaybookError(f"id de playbook inválido: {playbook_id!r}")
        steps = data["steps"]
        if not isinstance(steps, list) or not steps or len(steps) > MAX_STEPS:
            raise PlaybookError(f"{playbook_id}: steps deve ser lista de 1..{MAX_STEPS}")
        seen: set[str] = set()
        for step in steps:
            _validate_step(playbook_id, step, seen)
        trigger = data.get("trigger") or {}
        if not isinstance(trigger, dict):
            raise PlaybookError(f"{playbook_id}: trigger deve ser mapa")
        for key in ("rule_ids", "tags"):
            value = trigger.get(key) or []
            if not isinstance(value, list) \
                    or not all(isinstance(v, str) and v for v in value):
                raise PlaybookError(f"{playbook_id}: trigger.{key} deve ser lista de textos")
        min_sev = trigger.get("min_severity")
        if min_sev is not None and str(min_sev).lower() not in SEVERITIES:
            raise PlaybookError(f"{playbook_id}: trigger.min_severity inválida: {min_sev!r}")
        return cls(id=playbook_id, name=str(data.get("name", playbook_id)),
                   trigger=dict(trigger), steps=list(steps),
                   description=str(data.get("description", "")))

    def triggered_by(self, alert: Alert) -> bool:
        """True se o alerta casa com o gatilho (regra, tag ou severidade mínima definidos)."""
        rule_ids = self.trigger.get("rule_ids") or []
        if rule_ids and alert.rule_id not in rule_ids:
            return False
        tags = self.trigger.get("tags") or []
        if tags and not (set(tags) & set(alert.tags)):
            return False
        min_sev = self.trigger.get("min_severity")
        if min_sev and severity_rank(alert.severity) < severity_rank(str(min_sev)):
            return False
        return bool(rule_ids or tags or min_sev)


def load_playbooks(paths: Iterable[str | Path]) -> list[Playbook]:
    """Carrega playbooks YAML de arquivos/diretórios, ignorando documentos sem id/steps.

    Documento com id/steps mas inválido levanta PlaybookError (nunca
    entra meio-validado); id de playbook duplicado também recusa.
    """
    playbooks: list[Playbook] = []
    seen: set[str] = set()
    for path in paths:
        p = Path(path)
        files = sorted(p.rglob("*.y*ml")) if p.is_dir() else [p]
        for file in files:
            for doc in yaml.safe_load_all(file.read_text(encoding="utf-8")):
                if isinstance(doc, dict) and "steps" in doc and "id" not in doc:
                    # Playbook sem id era ignorado em silêncio: operador
                    # achava que a resposta estava ativa. Fail-closed.
                    raise PlaybookError(f"{file}: playbook com steps mas sem id")
                if isinstance(doc, dict) and "id" in doc and "steps" in doc:
                    playbook = Playbook.from_dict(doc)
                    if playbook.id in seen:
                        raise PlaybookError(f"playbook duplicado: {playbook.id}")
                    seen.add(playbook.id)
                    playbooks.append(playbook)
    return playbooks


@dataclass
class Execution:
    """Resultado da execução de um playbook: status geral e trilha dos passos."""
    playbook_id: str
    alert_id: str
    status: str  # completed|paused_approval|failed|partial|rolled_back
    steps: list[dict[str, Any]] = field(default_factory=list)
    id: str = field(default_factory=lambda: "exec-" + uuid.uuid4().hex[:12])
    started_at: str = field(default_factory=lambda: _now().isoformat())
    finished_at: str = ""
    tenant_id: str = ""
    environment: str = ""

    def to_dict(self) -> dict[str, Any]:
        """Serializa execução completa (id, horários, tenant, passos)."""
        return {"id": self.id, "playbook_id": self.playbook_id,
                "alert_id": self.alert_id, "status": self.status,
                "started_at": self.started_at, "finished_at": self.finished_at,
                "tenant_id": self.tenant_id or None,
                "environment": self.environment or None,
                "steps": [{k: v for k, v in step.items()
                           if not k.startswith("_")} for step in self.steps]}


class PlaybookExecutor:
    """Executa playbooks passo a passo via registro de conectores, com aprovação e trilha."""

    def __init__(self, registry: dict[str, Any]):
        """Guarda o registro; aprovações consumidas e passos concluídos são do executor."""
        self.registry = registry
        self._consumed_approvals: set[tuple[Any, ...]] = set()
        self._completed: set[tuple[str, str, str]] = set()

    # ---------------------------------------------------------- aprovação
    def _approval_for(self, playbook: Playbook, step_id: str, alert: Alert,
                      approved_steps: set[str],
                      approvals: list[Approval],
                      approved_by: str) -> dict[str, Any] | None:
        """Consome aprovação válida (uso único) ou devolve None.

        Formas aceitas em ``approved_steps``: ``passo`` (legado, escopo
        mínimo), ``playbook/passo`` e ``playbook/passo/alerta``.
        """
        for approval in approvals:
            key = ("approval", approval.playbook_id, approval.step_id,
                   approval.alert_id, approval.approver)
            if key in self._consumed_approvals:
                continue
            if approval.valid_for(playbook.id, step_id, alert.id):
                self._consumed_approvals.add(key)
                return {"scope": "alert", "approver": approval.approver,
                        "reason": approval.reason}
        for candidate, scope in (
                (f"{playbook.id}/{step_id}/{alert.id}", "alert"),
                (f"{playbook.id}/{step_id}", "playbook"),
                (step_id, "step")):
            if candidate in approved_steps:
                key = ("step", candidate)
                if key in self._consumed_approvals:
                    continue
                self._consumed_approvals.add(key)
                return {"scope": scope, "approver": approved_by or None}
        return None

    @staticmethod
    def _needs_approval(step: dict[str, Any], connector: Any) -> str | None:
        """Motivo da aprovação obrigatória, ou None se passo é livre."""
        if step["action"] in DESTRUCTIVE_ACTIONS:
            return "acao_destrutiva"
        if connector is not None and getattr(connector, "destructive", False):
            return "conector_destrutivo"
        if step.get("requires_approval"):
            return "playbook"
        return None

    def _done_modes(self, step: dict[str, Any]) -> tuple[bool, ...]:
        """Modos (dry/real) em que o passo já concluído conta p/ idempotência."""
        connector = self.registry.get(step["action"])
        if connector is not None and hasattr(connector, "dry_run"):
            return (bool(connector.dry_run),)
        return (False,)

    # ------------------------------------------------------------ rollback
    def _rollback_steps(self, execution: Execution, alert: Alert,
                        context: dict[str, Any],
                        only_ids: set[str] | None = None) -> bool:
        """Desfaz passos ok em ordem inversa; True se tudo desfeito/simulação."""
        all_ok = True
        for record in reversed(execution.steps):
            if record.get("status") != "ok":
                continue
            if only_ids is not None and record["id"] not in only_ids:
                continue
            spec = record.get("_rollback_spec")
            connector = self.registry.get(record["action"])
            entry: dict[str, Any] = {"id": record["id"], "action": record["action"],
                                     "at": _now().isoformat()}
            try:
                if spec:
                    rb_connector = self.registry.get(spec["action"])
                    if rb_connector is None:
                        raise PlaybookError(
                            f"rollback sem conector registrado: {spec['action']}")
                    params = render(spec.get("params") or {}, context)
                    if isinstance(params, dict):
                        params.setdefault("alert", _alert_summary(alert))
                    entry["result"] = rb_connector.run(params)
                    entry["via"] = spec["action"]
                elif connector is not None and hasattr(connector, "rollback"):
                    entry["result"] = connector.rollback(
                        record.get("_rollback_params") or record.get("_params") or {},
                        record.get("result"))
                    entry["via"] = "connector.rollback"
                else:
                    entry["status"] = "sem_rollback"
                    record["rollback"] = entry
                    if record.get("approval_required"):
                        all_ok = False
                    continue
                entry["status"] = "ok"
                if record.get("_done_key"):
                    self._completed.discard(record["_done_key"])
            except Exception as exc:  # rollback falho fica na trilha
                entry.update({"status": "error",
                              "error": f"{type(exc).__name__}: {exc}"})
                all_ok = False
            record["rollback"] = entry
        return all_ok

    def rollback_execution(self, execution: Execution, alert: Alert) -> Execution:
        """Reversão manual de execução concluída/parcial (ordem inversa)."""
        context = {"alert": alert.to_dict(), "steps": {}}
        ok = self._rollback_steps(execution, alert, context)
        execution.status = "rolled_back" if ok else "rollback_failed"
        execution.finished_at = _now().isoformat()
        return execution

    # -------------------------------------------------------------- execução
    def run(self, playbook: Playbook, alert: Alert,
            approved_steps: Iterable[str] = (),
            skip_steps: Iterable[str] = (),
            approvals: Iterable[Approval] = (),
            approved_by: str = "",
            allow_replay: bool = False) -> Execution:
        """Roda os passos (when, aprovação, retries, on_error, rollback).

        ``skip_steps`` retoma execução pausada sem repetir passo já
        concluído; sem ele, a idempotência interna do executor também
        evita repetir passo ok p/ o mesmo (playbook, alerta).
        """
        approved = {str(s) for s in approved_steps}
        skip = set(skip_steps)
        approval_list = list(approvals)
        context: dict[str, Any] = {"alert": alert.to_dict(), "steps": {}}
        execution = Execution(playbook.id, alert.id, "completed",
                              tenant_id=alert.tenant_id,
                              environment=alert.environment)
        for step in playbook.steps:
            step_id = str(step.get("id") or step["action"])
            record: dict[str, Any] = {"id": step_id, "action": step["action"],
                                      "started_at": _now().isoformat()}
            started = time.monotonic()
            done_key = None  # definido após saber dry_run do conector
            if step_id in skip or (not allow_replay and any(
                    (playbook.id, alert.id, step_id, mode) in self._completed
                    for mode in self._done_modes(step))):
                record["status"] = "already_done"
                execution.steps.append(record)
                continue
            try:
                if not eval_when(step.get("when"), context):
                    record["status"] = "skipped"
                    execution.steps.append(record)
                    continue
                connector = self.registry.get(step["action"])
                reason = self._needs_approval(step, connector)
                if reason:
                    record["approval_required"] = reason
                    granted = self._approval_for(
                        playbook, step_id, alert, approved, approval_list,
                        approved_by)
                    if granted is None:
                        record["status"] = "awaiting_approval"
                        execution.steps.append(record)
                        execution.status = "paused_approval"
                        execution.finished_at = _now().isoformat()
                        return _public(execution)
                    record["approval"] = granted
                if connector is None:
                    raise PlaybookError(f"ação sem conector registrado: {step['action']}")
                params = render(step.get("params") or {}, context)
                if not isinstance(params, dict):
                    raise PlaybookError(f"{step_id}: params renderizados não são mapa")
                params.setdefault("alert", _alert_summary(alert))
                record["params"] = sanitize_params(
                    {k: v for k, v in params.items() if k != "alert"})
                if hasattr(connector, "dry_run"):
                    record["dry_run"] = bool(connector.dry_run)
                result = self._with_retries(
                    connector, params, int(step.get("retries", 0)))
                record.update({"status": "ok", "result": sanitize_params(result)})
                record["_params"] = params
                rollback = step.get("rollback")
                if isinstance(rollback, str):
                    record["_rollback_spec"] = {"action": rollback, "params": {}}
                elif isinstance(rollback, dict):
                    record["_rollback_spec"] = rollback
                context["steps"][step_id] = result
                done_key = (playbook.id, alert.id, step_id,
                            bool(record.get("dry_run")))
                record["_done_key"] = done_key
                self._completed.add(done_key)
            except Exception as exc:  # trilha completa, sem derrubar o motor
                record.update({"status": "error",
                               "error": f"{type(exc).__name__}: {exc}"})
                record["duration_ms"] = round((time.monotonic() - started) * 1000, 1)
                execution.steps.append(record)
                if step.get("on_error", "stop") == "stop":
                    # Desfaz o que já foi feito antes de declarar falha.
                    if any(s.get("status") == "ok" for s in execution.steps):
                        self._rollback_steps(execution, alert, context)
                    execution.status = "failed"
                    execution.finished_at = _now().isoformat()
                    return _public(execution)
                execution.status = "partial"
                continue
            record["duration_ms"] = round((time.monotonic() - started) * 1000, 1)
            execution.steps.append(record)
        execution.finished_at = _now().isoformat()
        return _public(execution)

    @staticmethod
    def _with_retries(connector: Any, params: dict[str, Any], retries: int) -> Any:
        """Chama o conector repetindo em erro até o nº de retries, com espera curta crescente."""
        retries = max(0, min(int(retries), MAX_RETRIES))
        attempt = 0
        while True:
            try:
                return connector.run(params)
            except Exception:
                attempt += 1
                if attempt > retries:
                    raise
                time.sleep(min(0.1 * attempt, 1.0))


def _alert_summary(alert: Alert) -> dict[str, Any]:
    """Resumo mínimo do alerta p/ conector (sem contexto/evidência bruta)."""
    return {"id": alert.id, "rule_id": alert.rule_id, "title": alert.title,
            "severity": alert.severity, "tenant_id": alert.tenant_id or None,
            "environment": alert.environment or None}


def _public(execution: Execution) -> Execution:
    """Remove campos internos (_params/_rollback_spec) da trilha pública.

    Rollback manual posterior usa o que restou: conector com
    ``rollback`` recebe params sanitizados do registro.
    """
    for record in execution.steps:
        params = record.pop("_params", None)
        if params is not None and "_rollback_params" not in record:
            record["_rollback_params"] = params
    return execution
