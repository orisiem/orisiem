"""Política central assinada: esquema fechado, verificação, precedência e mesclagem.

Inclui `validate_body()`, que valida somente o corpo da política (seções, módulos,
limites e regras). O núcleo chama `validate_body()` antes de aplicar qualquer
mudança, garantindo rejeição com exceção e rollback em política inválida.
"""

from __future__ import annotations

import json
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .config import deep_merge
from .crypto import verify_object
from .version import PROTOCOL

DEFAULT_BODY: dict[str, Any] = {
    "modules": {
        "files": {
            "enabled": False, "paths": [], "rotate_detect": "inode+size",
            "read_from_end": True, "max_line_bytes": 8192, "poll_seconds": 1.0,
        },
        "syslog": {
            "enabled": False, "bind": "127.0.0.1",
            "listen_udp": None, "listen_tcp": None, "path": None,
        },
        "winevent": {
            "enabled": False, "channels": [], "min_level": 3,
            "sim_path": None, "poll_seconds": 5.0,
        },
        "journald": {
            "enabled": False, "units": [], "since_minutes": 5,
            "use_journalctl": True, "poll_seconds": 5.0,
        },
        "edr": {
            "enabled": False, "signals": [], "poll_seconds": 2.0,
            "hash_mode": "off", "hash_max_mb": 50, "simulate": False,
            "watch_paths": [], "persistence_paths": [],
        },
        "av": {
            "enabled": False, "provider": "none",
            "events_path": None, "status_path": None, "poll_seconds": 30.0,
        },
        "inventory": {"enabled": False, "interval_seconds": 86400},
    },
    "correlation": {"enabled": False, "rules": []},
    "queue": {
        "max_queue_mb": 500, "min_free_mb": 200,
        "batch_bytes": 524288, "batch_events": 500, "flush_seconds": 5,
    },
    "transport": {
        "heartbeat_seconds": 60, "timeout_seconds": 15,
        "backoff_base": 2, "backoff_max": 300,
    },
    "actions": {
        "allow": [
            "pause_module", "resume_module", "set_verbosity",
            "flush_queue", "collect_diagnostics",
        ]
    },
    "quiet_mode": False,
}

ALLOWED_BODY_KEYS = frozenset(DEFAULT_BODY)
ALLOWED_MODULES = frozenset(DEFAULT_BODY["modules"])
ALLOWED_ACTIONS = frozenset(DEFAULT_BODY["actions"]["allow"])
ALLOWED_QUEUE_KEYS = frozenset(DEFAULT_BODY["queue"])
ALLOWED_TRANSPORT_KEYS = frozenset(DEFAULT_BODY["transport"])
ALLOWED_CORRELATION_KEYS = frozenset(DEFAULT_BODY["correlation"])
ALLOWED_CORRELATION_OPS = frozenset(
    {"eq", "ne", "in", "contains", "startswith", "regex", "exists", "gt", "lt", "gte", "lte"}
)
SCOPE_RANK = {"tenant": 0, "group": 1, "host": 2}
NUMERIC_LIMITS = {
    "queue.max_queue_mb": (16, 65536),
    "queue.min_free_mb": (16, 8192),
    "queue.batch_bytes": (16384, 4194304),
    "queue.batch_events": (1, 10000),
    "queue.flush_seconds": (1, 300),
    "transport.heartbeat_seconds": (10, 3600),
    "transport.timeout_seconds": (2, 120),
    "transport.backoff_base": (1, 60),
    "transport.backoff_max": (10, 3600),
}
REQUIRED_DOC_FIELDS = ("version", "tenant_id", "scope", "issued_at", "expires_at", "body", "signature")

# Esquema de campos por módulo: campo -> tipo esperado.
# Tipos: bool, int, num, str, opt_str, opt_int, str_list, int_list.
MODULE_SCHEMA: dict[str, dict[str, str]] = {
    "files": {
        "paths": "str_list", "rotate_detect": "str", "read_from_end": "bool",
        "max_line_bytes": "int", "multiline_start": "opt_str",
        "poll_seconds": "num", "severity": "int",
    },
    "syslog": {
        "bind": "str", "listen_udp": "opt_int", "listen_tcp": "opt_int",
        "path": "opt_str", "read_from_end": "bool",
        "max_line_bytes": "int", "poll_seconds": "num",
    },
    "winevent": {
        "channels": "str_list", "min_level": "int", "event_ids": "int_list",
        "sim_path": "opt_str", "read_from_end": "bool",
        "max_line_bytes": "int", "poll_seconds": "num",
    },
    "journald": {
        "units": "str_list", "since_minutes": "int", "use_journalctl": "bool",
        "path": "opt_str", "read_from_end": "bool",
        "max_line_bytes": "int", "poll_seconds": "num",
    },
    "edr": {
        "signals": "str_list", "simulate": "bool", "hash_mode": "str",
        "hash_max_mb": "int", "watch_paths": "str_list",
        "persistence_paths": "str_list", "auth_log": "opt_str",
        "emit_exit": "bool", "emit_initial": "bool", "rate": "int",
        "poll_seconds": "num",
    },
    "av": {
        "provider": "str", "events_path": "opt_str", "status_path": "opt_str",
        "status_interval_seconds": "num", "read_from_end": "bool",
        "max_line_bytes": "int", "poll_seconds": "num",
    },
    "inventory": {"interval_seconds": "num", "poll_seconds": "num"},
}


class PolicyError(Exception):
    """Política rejeitada: esquema, assinatura, escopo ou validade."""


# ============================================================================
# Validação de tipos
# ============================================================================

def _is_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _is_num(value: Any) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool)


def _check_value(kind: str, value: Any, path: str) -> None:
    if kind == "bool":
        if not isinstance(value, bool):
            raise PolicyError(f"{path} deve ser booleano")
        return
    if kind == "int":
        if not _is_int(value):
            raise PolicyError(f"{path} deve ser inteiro")
        return
    if kind == "num":
        if not _is_num(value):
            raise PolicyError(f"{path} deve ser número")
        return
    if kind == "str":
        if not isinstance(value, str):
            raise PolicyError(f"{path} deve ser texto")
        return
    if kind == "opt_str":
        if value is not None and not isinstance(value, str):
            raise PolicyError(f"{path} deve ser texto ou nulo")
        return
    if kind == "opt_int":
        if value is not None and not _is_int(value):
            raise PolicyError(f"{path} deve ser inteiro ou nulo")
        return
    if kind == "str_list":
        if not isinstance(value, list) or any(not isinstance(item, str) for item in value):
            raise PolicyError(f"{path} deve ser lista de textos")
        return
    if kind == "int_list":
        if not isinstance(value, list) or any(not _is_int(item) for item in value):
            raise PolicyError(f"{path} deve ser lista de inteiros")
        return
    raise PolicyError(f"{path}: tipo desconhecido {kind!r}")


# ============================================================================
# Validação de regras de correlação e do corpo
# ============================================================================

def _parse_iso(value: str) -> float:
    try:
        text = value.replace("Z", "+00:00")
        return datetime.fromisoformat(text).timestamp()
    except (ValueError, AttributeError) as exc:
        raise PolicyError(f"data inválida: {value!r}") from exc


def _check_condition(cond: Any, index: int, prefix: str = "match") -> None:
    if not isinstance(cond, dict):
        raise PolicyError(f"regra[{index}].{prefix} deve ser objeto")
    if "all" in cond or "any" in cond:
        children = cond.get("all") if "all" in cond else cond.get("any")
        if not isinstance(children, list) or not children:
            raise PolicyError(f"regra[{index}].{prefix} exige lista não vazia")
        for child in children:
            _check_condition(child, index, prefix)
        return
    if "field" not in cond or "op" not in cond:
        raise PolicyError(f"regra[{index}].{prefix} exige field e op")
    if cond["op"] not in ALLOWED_CORRELATION_OPS:
        raise PolicyError(f"regra[{index}].{prefix} operador proibido: {cond['op']}")
    if not isinstance(cond["field"], str) or not cond["field"].strip():
        raise PolicyError(f"regra[{index}].{prefix} field deve ser texto não vazio")
    if cond["op"] == "regex":
        value = str(cond.get("value", ""))
        if len(value) > 256:
            raise PolicyError(f"regra[{index}].{prefix} regex acima de 256 caracteres")


def _check_rule(rule: Any, index: int) -> None:
    if not isinstance(rule, dict):
        raise PolicyError(f"regra[{index}] deve ser objeto")
    for field in ("id", "name", "match"):
        if field not in rule:
            raise PolicyError(f"regra[{index}] sem campo obrigatório: {field}")
    if not str(rule["id"]).strip():
        raise PolicyError(f"regra[{index}] com id vazio")
    if not isinstance(rule["name"], str) or not rule["name"].strip():
        raise PolicyError(f"regra[{index}] com name inválido")
    severity = rule.get("severity", 5)
    if not _is_int(severity) or not (0 <= severity <= 10):
        raise PolicyError(f"regra[{index}] com severity inválida: {severity!r}")
    window = rule.get("window_seconds", 60)
    if not _is_num(window) or window <= 0:
        raise PolicyError(f"regra[{index}] com window_seconds não positiva")
    threshold = rule.get("threshold")
    if threshold is not None:
        if not isinstance(threshold, dict):
            raise PolicyError(f"regra[{index}].threshold deve ser objeto")
        count = threshold.get("count", 1)
        if not _is_int(count) or count < 1:
            raise PolicyError(f"regra[{index}].threshold.count deve ser inteiro positivo")
        group_by = threshold.get("group_by", [])
        if not isinstance(group_by, list) or any(not isinstance(f, str) for f in group_by):
            raise PolicyError(f"regra[{index}].threshold.group_by deve ser lista de textos")
    emit = rule.get("emit")
    if emit is not None and not isinstance(emit, dict):
        raise PolicyError(f"regra[{index}].emit deve ser objeto")
    suppress = rule.get("suppress_seconds", 0)
    if not _is_num(suppress) or suppress < 0:
        raise PolicyError(f"regra[{index}].suppress_seconds deve ser número não negativo")

    _check_condition(rule["match"], index)
    sequence = rule.get("sequence")
    if sequence is not None:
        if not isinstance(sequence, list):
            raise PolicyError(f"regra[{index}].sequence deve ser lista")
        for step_index, step in enumerate(sequence):
            _check_condition(step, index, prefix=f"sequence[{step_index}]")


def validate_body(body: Any) -> None:
    """Valida somente o corpo da política (esquema fechado). Lança PolicyError."""
    if not isinstance(body, dict):
        raise PolicyError("body deve ser objeto")

    unknown = set(body) - ALLOWED_BODY_KEYS
    if unknown:
        raise PolicyError("seções desconhecidas no body: " + ", ".join(sorted(unknown)))

    modules = body.get("modules")
    if modules is not None:
        if not isinstance(modules, dict):
            raise PolicyError("modules deve ser objeto")
        unknown_modules = set(modules) - ALLOWED_MODULES
        if unknown_modules:
            raise PolicyError("módulos desconhecidos: " + ", ".join(sorted(unknown_modules)))
        for name, cfg in modules.items():
            if not isinstance(cfg, dict):
                raise PolicyError(f"módulo {name}: configuração deve ser objeto")
            schema = MODULE_SCHEMA.get(name, {})
            allowed_fields = set(schema) | {"enabled"}
            extra_fields = set(cfg) - allowed_fields
            if extra_fields:
                raise PolicyError(
                    f"módulo {name}: campos desconhecidos: " + ", ".join(sorted(extra_fields))
                )
            if "enabled" in cfg:
                _check_value("bool", cfg["enabled"], f"modules.{name}.enabled")
            for field, kind in schema.items():
                if field in cfg:
                    _check_value(kind, cfg[field], f"modules.{name}.{field}")

    queue = body.get("queue")
    if queue is not None:
        if not isinstance(queue, dict):
            raise PolicyError("queue deve ser objeto")
        unknown_queue = set(queue) - ALLOWED_QUEUE_KEYS
        if unknown_queue:
            raise PolicyError("queue: campos desconhecidos: " + ", ".join(sorted(unknown_queue)))

    transport = body.get("transport")
    if transport is not None:
        if not isinstance(transport, dict):
            raise PolicyError("transport deve ser objeto")
        unknown_transport = set(transport) - ALLOWED_TRANSPORT_KEYS
        if unknown_transport:
            raise PolicyError(
                "transport: campos desconhecidos: " + ", ".join(sorted(unknown_transport))
            )

    correlation = body.get("correlation")
    if correlation is not None:
        if not isinstance(correlation, dict):
            raise PolicyError("correlation deve ser objeto")
        unknown_correlation = set(correlation) - ALLOWED_CORRELATION_KEYS
        if unknown_correlation:
            raise PolicyError(
                "correlation: campos desconhecidos: " + ", ".join(sorted(unknown_correlation))
            )
        if "enabled" in correlation:
            _check_value("bool", correlation["enabled"], "correlation.enabled")
        rules = correlation.get("rules") or []
        if not isinstance(rules, list):
            raise PolicyError("correlation.rules deve ser lista")
        for index, rule in enumerate(rules):
            _check_rule(rule, index)

    actions = body.get("actions")
    if actions is not None:
        if not isinstance(actions, dict):
            raise PolicyError("actions deve ser objeto")
        extra_actions = set(actions) - {"allow"}
        if extra_actions:
            raise PolicyError("actions: campos desconhecidos: " + ", ".join(sorted(extra_actions)))
        allowed_actions = actions.get("allow") or []
        if not isinstance(allowed_actions, list):
            raise PolicyError("actions.allow deve ser lista")
        forbidden = [a for a in allowed_actions if a not in ALLOWED_ACTIONS]
        if forbidden:
            raise PolicyError("ações não permitidas: " + ", ".join(map(str, forbidden)))

    if "quiet_mode" in body:
        _check_value("bool", body["quiet_mode"], "quiet_mode")

    for path, (low, high) in NUMERIC_LIMITS.items():
        section, key = path.split(".")
        container = body.get(section) or {}
        if isinstance(container, dict) and key in container:
            value = container[key]
            if not _is_int(value) or not (low <= value <= high):
                raise PolicyError(f"{path} fora do intervalo {low}..{high}: {value!r}")


def validate_policy(doc: Any, *, tenant_id: str | None = None, now: float | None = None) -> None:
    """Validação de esquema fechado do documento completo. Lança PolicyError."""
    if not isinstance(doc, dict):
        raise PolicyError("política deve ser objeto")
    for field in REQUIRED_DOC_FIELDS:
        if field not in doc:
            raise PolicyError(f"política sem campo obrigatório: {field}")

    extra = set(doc) - set(REQUIRED_DOC_FIELDS)
    if extra:
        raise PolicyError("campos desconhecidos na política: " + ", ".join(sorted(extra)))

    if not _is_int(doc["version"]) or doc["version"] < 1:
        raise PolicyError("version deve ser inteiro positivo")

    if tenant_id is not None and str(doc["tenant_id"]) != str(tenant_id):
        raise PolicyError(
            f"política de outro tenant: {doc['tenant_id']!r} != {tenant_id!r}"
        )

    scope = doc["scope"]
    if not isinstance(scope, dict) or scope.get("type") not in SCOPE_RANK or not scope.get("id"):
        raise PolicyError("scope inválido: exige type (tenant|group|host) e id")

    issued = _parse_iso(doc["issued_at"])
    expires = _parse_iso(doc["expires_at"])
    if expires <= issued:
        raise PolicyError("expires_at deve ser posterior a issued_at")
    current = time.time() if now is None else now
    if expires <= current:
        raise PolicyError("política expirada")

    signature = doc["signature"]
    if not isinstance(signature, dict) or signature.get("alg") != "HMAC-SHA256":
        raise PolicyError("assinatura deve ser {alg: HMAC-SHA256, key_id, value}")
    if not signature.get("key_id") or not signature.get("value"):
        raise PolicyError("assinatura sem key_id ou value")

    validate_body(doc["body"])


def verify_policy(doc: dict[str, Any], keys: dict[str, bytes], **kwargs: Any) -> None:
    """Valida esquema e assinatura. Lança PolicyError."""
    validate_policy(doc, **kwargs)
    key_id = doc["signature"]["key_id"]
    key = keys.get(key_id)
    if key is None:
        raise PolicyError(f"key_id desconhecido: {key_id}")
    if not verify_object(key, doc):
        raise PolicyError("assinatura inválida")


def merge_bodies(docs: list[dict[str, Any]]) -> dict[str, Any]:
    """Mescla políticas por precedência: tenant < grupo < host."""
    ordered = sorted(docs, key=lambda d: (SCOPE_RANK[d["scope"]["type"]], d["version"]))
    merged = json.loads(json.dumps(DEFAULT_BODY))
    for doc in ordered:
        merged = deep_merge(merged, doc["body"])
    return merged


class PolicyManager:
    """Carrega políticas assinadas do diretório local e resolve a política efetiva."""

    FILE_BY_SCOPE = {"tenant": "tenant.json", "group": "group.json", "host": "host.json"}

    def __init__(
        self,
        policy_dir: Path,
        tenant_id: str,
        keys: dict[str, bytes],
        audit: Any = None,
    ) -> None:
        self.policy_dir = Path(policy_dir)
        self.tenant_id = tenant_id
        self.keys = keys
        self.audit = audit
        self._version = 0
        self._body: dict[str, Any] = json.loads(json.dumps(DEFAULT_BODY))
        self._applied_path = self.policy_dir / "policy.applied.json"

    # --------------------------------------------------------------- leitura
    def _read_doc(self, scope_type: str) -> dict[str, Any] | None:
        path = self.policy_dir / self.FILE_BY_SCOPE[scope_type]
        if not path.is_file():
            return None
        try:
            doc = json.loads(path.read_text(encoding="utf-8"))
        except json.JSONDecodeError as exc:
            raise PolicyError(f"política ilegível em {path.name}: {exc}") from exc
        return doc

    def resolve(self, *, now: float | None = None) -> tuple[int, dict[str, Any], list[dict[str, Any]]]:
        """Retorna (versão_efetiva, body_efetivo, documentos_aplicados)."""
        docs: list[dict[str, Any]] = []
        for scope_type in ("tenant", "group", "host"):
            doc = self._read_doc(scope_type)
            if doc is None:
                continue
            try:
                verify_policy(doc, self.keys, tenant_id=self.tenant_id, now=now)
            except PolicyError as exc:
                if "expirada" in str(exc):
                    self._audit("policy_expired", scope_type, "skipped")
                    continue
                raise
            if doc["scope"]["type"] != scope_type:
                raise PolicyError(
                    f"arquivo {scope_type}.json contém escopo {doc['scope']['type']!r}"
                )
            docs.append(doc)

        version = max((int(d["version"]) for d in docs), default=0)
        body = merge_bodies(docs) if docs else json.loads(json.dumps(DEFAULT_BODY))
        return version, body, docs

    # -------------------------------------------------------------- aplicação
    def load_and_apply(
        self, *, now: float | None = None
    ) -> tuple[int, dict[str, Any], tuple[int, dict[str, Any]]]:
        version, body, docs = self.resolve(now=now)
        previous = (self._version, self._body)
        self._version, self._body = version, body
        self._persist(version, body, docs)
        self._audit("policy_applied", f"v{version}", "ok")
        return version, body, previous

    def rollback(self, previous: tuple[int, dict[str, Any]]) -> None:
        self._version, self._body = previous
        self._persist(self._version, self._body, [])
        self._audit("policy_rollback", f"v{self._version}", "ok")

    def _persist(self, version: int, body: dict[str, Any], docs: list[dict[str, Any]]) -> None:
        self.policy_dir.mkdir(parents=True, exist_ok=True)
        payload = {
            "protocol": PROTOCOL,
            "version": version,
            "tenant_id": self.tenant_id,
            "applied_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "sources": [d["scope"] for d in docs],
            "body": body,
        }
        tmp = self._applied_path.with_suffix(".tmp")
        tmp.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
        tmp.replace(self._applied_path)

    def _audit(self, action: str, target: str, result: str) -> None:
        if self.audit is not None:
            try:
                self.audit.record("policy", action, target, result)
            except Exception:
                pass

    @property
    def version(self) -> int:
        return self._version

    @property
    def body(self) -> dict[str, Any]:
        return self._body

    def module_cfg(self, name: str) -> dict[str, Any]:
        return dict((self._body.get("modules") or {}).get(name) or {})

    def module_enabled(self, name: str) -> bool:
        return bool(self.module_cfg(name).get("enabled"))