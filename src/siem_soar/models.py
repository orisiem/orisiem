"""Modelos centrais (código original, Apache-2.0 proposta).

Evento normalizado em campos planos com notação pontilhada
(ex.: ``source.ip``, ``user.name``), inspirado conceitualmente em
ECS/OCSF, sem copiar schemas proprietários.
"""
from __future__ import annotations

import copy
import hashlib
import json
import math
import itertools
import os
from dataclasses import dataclass, field, asdict
from datetime import datetime, timezone
from typing import Any

SEVERITIES = ["informational", "low", "medium", "high", "critical"]

# IDs: prefixo aleatório por processo + contador monotônico. Mesmo
# formato hex de antes, sem um uuid4 (syscall de entropia) por evento —
# era ~14% do custo de ingestão no perfil. Único dentro do processo
# (contador) e entre processos/reinícios com prob. ~1-2^-32 por par.
_ID_PREFIX = os.urandom(4).hex()
_ID_COUNTER = itertools.count()


def _iterative_repr(value: Any, max_depth: int = 25) -> str:
    """repr estável sem recursão: pilha explícita, teto de profundidade.

    Dicts têm chaves ordenadas por str(chave); ciclos viram ``<ciclo>`` e
    estruturas além do teto viram ``<profundo>``. Nunca levanta.
    """
    parts: list[str] = []
    seen: set[int] = set()
    stack: list[tuple[str, Any, int]] = [("value", value, 0)]
    while stack:
        kind, item, depth = stack.pop()
        if kind == "text":
            parts.append(str(item))
            continue
        if isinstance(item, dict):
            if id(item) in seen:
                parts.append("<ciclo>")
                continue
            if depth >= max_depth:
                parts.append("<profundo>")
                continue
            seen.add(id(item))
            items = sorted(item.items(), key=lambda kv: str(kv[0]))
            stack.append(("text", "}", depth))
            for i in range(len(items) - 1, -1, -1):
                key, val = items[i]
                if i < len(items) - 1:
                    stack.append(("text", ", ", depth))
                stack.append(("value", val, depth + 1))
                stack.append(("text", f"{key!r}: ", depth))
            stack.append(("text", "{", depth))
        elif isinstance(item, (list, tuple)):
            if id(item) in seen:
                parts.append("<ciclo>")
                continue
            if depth >= max_depth:
                parts.append("<profundo>")
                continue
            seen.add(id(item))
            opener, closer = ("[", "]") if isinstance(item, list) else ("(", ")")
            stack.append(("text", closer, depth))
            for i in range(len(item) - 1, -1, -1):
                if i < len(item) - 1:
                    stack.append(("text", ", ", depth))
                stack.append(("value", item[i], depth + 1))
            stack.append(("text", opener, depth))
        else:
            try:
                parts.append(repr(item))
            except Exception:
                parts.append(f"<{type(item).__name__}>")
    return "".join(parts)


def _new_id() -> str:
    """ID hex de 16 chars (prefixo do processo + contador)."""
    return f"{_ID_PREFIX}{next(_ID_COUNTER) & 0xFFFFFFFF:08x}"


def severity_rank(name: str) -> int:
    """Posição da severidade na escala (informational..critical); desconhecida vale low."""
    try:
        return SEVERITIES.index(str(name).lower())
    except ValueError:
        return 1  # low


def parse_timestamp(value: Any) -> datetime:
    """Converte datetime, epoch (s/ms) ou texto ISO em datetime com fuso; inválido/ausente vira agora (UTC)."""
    if isinstance(value, datetime):
        return value if value.tzinfo else value.replace(tzinfo=timezone.utc)
    # bool é subclasse de int: True/False não são epoch (virariam 1970)
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        if not math.isfinite(value):  # NaN/inf não são instantes
            return datetime.now(timezone.utc)
        ts = value / 1000.0 if value > 10_000_000_000 else float(value)
        try:
            return datetime.fromtimestamp(ts, tz=timezone.utc)
        except (OverflowError, OSError, ValueError):
            return datetime.now(timezone.utc)
    if isinstance(value, str) and value.strip():
        text = value.strip().replace("Z", "+00:00")
        try:
            dt = datetime.fromisoformat(text)
            return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
        except ValueError:
            pass
    return datetime.now(timezone.utc)


@dataclass
class Event:
    """Evento normalizado: campos planos pontilhados, timestamp, origem, id e registro bruto."""
    fields: dict[str, Any]
    # None = "agora" (preenchido no __post_init__); distinguir o default de
    # um timestamp explícito permite à normalização preservar o original
    # sem bloquear a extração de timestamp embutido na mensagem.
    timestamp: datetime | None = None
    source: str = "unknown"
    id: str = field(default_factory=_new_id)
    raw: Any = None
    tenant_id: str = ""
    environment: str = ""
    timestamp_explicit: bool = field(default=False, repr=False, compare=False)

    def __post_init__(self) -> None:
        """Valida tipos, copia fields e preenche timestamp ausente (UTC)."""
        if not isinstance(self.fields, dict):
            raise TypeError(
                f"Event.fields deve ser dict, não {type(self.fields).__name__}")
        # cópia rasa: mutar o dict do chamador não altera o evento
        self.fields = dict(self.fields)
        if self.timestamp is None:
            self.timestamp = datetime.now(timezone.utc)
        elif not isinstance(self.timestamp, datetime):
            raise TypeError(
                "Event.timestamp deve ser datetime ou None, não "
                f"{type(self.timestamp).__name__}")
        else:
            if self.timestamp.tzinfo is None:  # naive = UTC (convenção)
                self.timestamp = self.timestamp.replace(tzinfo=timezone.utc)
            if not self.timestamp_explicit:
                self.timestamp_explicit = True
        self.source = str(self.source)
        self.id = str(self.id)
        self.tenant_id = str(self.tenant_id or "")
        self.environment = str(self.environment or "")

    @classmethod
    def from_dict(cls, data: dict[str, Any], source: str = "json") -> "Event":
        """Cria Event achatando o dict e extraindo o timestamp dos campos conhecidos."""
        if not isinstance(data, dict):
            raise TypeError(
                f"Event.from_dict exige dict, não {type(data).__name__}")
        data = copy.deepcopy(data)  # nunca aliasar/mutar o dict do chamador
        fields = flatten(data)
        # remove TODAS as chaves de timestamp (a secundária não vaza p/
        # fields) e usa a primeira presente, na ordem de precedência
        values = [fields.pop(key, None)
                  for key in ("@timestamp", "timestamp", "event.created")]
        raw_ts = next((v for v in values if v not in (None, "")), None)
        ts = parse_timestamp(raw_ts) if raw_ts is not None else None
        return cls(fields=fields, timestamp=ts, source=source, raw=data)

    def get(self, name: str, default: Any = None) -> Any:
        """Lê campo pelo nome canônico, tolerando aliases comuns; ausente devolve o padrão."""
        if name in self.fields:
            return self.fields[name]
        # tolera aliases comuns sem exigir normalização prévia
        for alias in FIELD_ALIASES.get(name, ()):
            if alias in self.fields:
                return self.fields[alias]
        return default

    def fingerprint(self) -> str:
        """Hash curto e estável dos campos (JSON ordenado), para deduplicação.

        Exclui campos voláteis/de ingestão (``ori.*``, ``log.original``,
        ``ocsf.time``): o mesmo evento reingerido com outra ordem de
        chaves ou outro parser tem o mesmo fingerprint.
        """
        stable = {k: v for k, v in self.fields.items()
                  if not k.startswith("ori.")
                  and k not in ("log.original", "ocsf.time")}
        try:
            blob = json.dumps(stable, sort_keys=True, default=str)
        except (TypeError, ValueError, RecursionError):
            # chaves não-JSON, ciclo ou aninhamento profundo: serialização
            # iterativa com teto de profundidade (repr/json recursivos
            # estouram a pilha no Python 3.11)
            blob = _iterative_repr(stable)
        return hashlib.sha256(
            blob.encode("utf-8", "replace")).hexdigest()[:16]

    def to_dict(self) -> dict[str, Any]:
        """Serializa id, @timestamp ISO, origem e campos planos."""
        # campos do evento primeiro: id/@timestamp/source autoritativos
        # nunca são sobrescritos por campo homônimo vindo do log (spoofing)
        data = {
            **self.fields,
            "id": self.id,
            "@timestamp": self.timestamp.isoformat(),
            "source": self.source,
        }
        if self.tenant_id:
            data.update({"tenant_id": self.tenant_id,
                         "ori.tenant_id": self.tenant_id,
                         "environment": self.environment,
                         "ori.environment": self.environment})
        return data


FIELD_ALIASES: dict[str, tuple[str, ...]] = {
    "source.ip": ("src_ip", "src", "source_ip", "client.ip", "remote_ip"),
    "destination.ip": ("dst_ip", "dest_ip", "destination_ip"),
    "user.name": ("user", "username", "account", "actor.user.name"),
    "host.name": ("hostname", "host", "computer", "device.hostname"),
    "process.name": ("process", "image", "exe"),
    "process.command_line": ("command_line", "cmdline", "command"),
    "event.action": ("action", "activity", "event_type"),
    "event.outcome": ("outcome", "result", "status"),
    "message": ("msg", "log", "description"),
}


def flatten(data: Any, prefix: str = "", _depth: int = 0) -> dict[str, Any]:
    """Achata dicts aninhados em chaves pontilhadas, preservando listas e escalares."""
    out: dict[str, Any] = {}
    if isinstance(data, dict):
        for key, value in data.items():
            name = f"{prefix}.{key}" if prefix else str(key)
            # aninhamento hostil: além do limite o valor fica opaco,
            # sem estourar a pilha nem perder o campo
            if isinstance(value, dict) and _depth < 50:
                out.update(flatten(value, name, _depth + 1))
            else:
                out[name] = value
    elif prefix:
        out[prefix] = data
    return out


@dataclass
class Alert:
    """Alerta de detecção/correlação/CTI: regra, severidade, eventos, grupo, tags e contexto."""
    rule_id: str
    title: str
    severity: str
    event_ids: list[str]
    group_key: dict[str, Any] = field(default_factory=dict)
    tags: list[str] = field(default_factory=list)
    description: str = ""
    context: dict[str, Any] = field(default_factory=dict)
    created_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    id: str = field(default_factory=lambda: "al-" + _new_id()[4:])  # 12 hex únicos
    kind: str = "detection"  # detection | correlation
    tenant_id: str = ""
    environment: str = ""

    def to_dict(self) -> dict[str, Any]:
        """Serializa o alerta com created_at em ISO."""
        data = asdict(self)
        data["created_at"] = self.created_at.isoformat()
        return data
