"""Parsers de entrada do ORI SIEM.

Formatos suportados: JSON/JSONL, syslog (RFC 3164 e ISO-8601), CEF,
pares chave=valor e texto livre. Nenhum parser executa codigo do
conteudo (sem eval, sem exec, sem pickle).
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass
from datetime import datetime
from typing import Any

from .errors import ParseError
from .models import flatten, parse_timestamp

_SYSLOG = re.compile(
    r"^(?:<\d+>)?"
    r"(?P<ts>\w{3}\s+\d+\s+[\d:]+|\d{4}-\d{2}-\d{2}T[\d:.]+(?:Z|[+-]\d{2}:?\d{2})?)\s+"
    r"(?P<host>\S+)\s+(?P<app>[\w.\-/]+)(?:\[\d+\])?:\s*(?P<message>.*)$"
)
_KV = re.compile(r"([A-Za-z_][\w.\-]*)=(\"[^\"]*\"|'[^']*'|\S+)")
_SSH_FAIL = re.compile(r"Failed password for (?:invalid user )?(\S+) from (\S+)")
_SSH_OK = re.compile(r"Accepted \S+ for (\S+) from (\S+)")
_CEF_HEADER = re.compile(
    r"^CEF:(\d+)\|([^|]*)\|([^|]*)\|([^|]*)\|([^|]*)\|([^|]*)\|([^|]*)\|(.*)$"
)
_CEF_EXT = re.compile(r"(\w+)=((?:[^=\\\\]|\\.)*?)(?=\s+\w+=|$)")
_CEF_ESC = re.compile(r"\\([|=])")

_CEF_SEVERITY = ((3, "low"), (6, "medium"), (8, "high"), (10, "critical"))


@dataclass(frozen=True, slots=True)
class Parsed:
    """Resultado de um parse: campos, instante e formato detectado."""

    fields: dict[str, Any]
    timestamp: datetime | None = None
    fmt: str = "text"


def _unquote(value: str) -> str:
    """Remove aspas envolventes de um valor chave=valor."""
    if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
        return value[1:-1]
    return value


def _from_json(data: dict[str, Any]) -> Parsed:
    """Normaliza um objeto JSON: achata, extrai timestamp e mapeia campos comuns."""
    flat = flatten(data)
    ts: datetime | None = None
    for key in ("@timestamp", "timestamp", "time", "TimeCreated", "ts"):
        if key in flat:
            ts = parse_timestamp(flat.pop(key))
            break
    if "EventID" in flat:
        flat.setdefault("event.code", str(flat.pop("EventID")))
    if "Computer" in flat:
        flat.setdefault("host.name", flat.pop("Computer"))
    if "TargetUserName" in flat:
        flat.setdefault("user.name", flat.pop("TargetUserName"))
    if "IpAddress" in flat:
        flat.setdefault("source.ip", flat.pop("IpAddress"))
    return Parsed(flat, ts, "json")


def _from_syslog(match: re.Match, line: str) -> Parsed:
    """Interpreta uma linha syslog, extraindo host, processo, SSH e chave=valor."""
    fields: dict[str, Any] = {
        "host.name": match.group("host"),
        "process.name": match.group("app"),
        "message": match.group("message"),
    }
    ts = parse_timestamp(match.group("ts"))
    msg = fields["message"]
    if fail := _SSH_FAIL.search(msg):
        fields.update({"event.action": "logon", "event.outcome": "failure",
                       "user.name": fail.group(1), "source.ip": fail.group(2)})
    elif ok := _SSH_OK.search(msg):
        fields.update({"event.action": "logon", "event.outcome": "success",
                       "user.name": ok.group(1), "source.ip": ok.group(2)})
    for key, value in _KV.findall(msg):
        fields.setdefault(key, _unquote(value))
    return Parsed(fields, ts, "syslog")


def _from_cef(line: str) -> Parsed:
    """Interpreta uma linha CEF (Common Event Format)."""
    match = _CEF_HEADER.match(line)
    if not match:
        return Parsed({"message": line}, None, "text")
    version, vendor, product, device_ver, sig_id, name, severity, extension = match.groups()
    try:
        sev_num = int(float(severity or 0))
    except ValueError:
        sev_num = 0
    level = "info"
    for limit, label in _CEF_SEVERITY:
        if sev_num <= limit:
            level = label
            break
    fields: dict[str, Any] = {
        "event.vendor": vendor, "event.product": product,
        "event.version": device_ver, "event.code": sig_id,
        "rule.name": name, "event.severity": level,
        "cef.version": version, "message": name,
    }
    for key, raw in _CEF_EXT.findall(extension or ""):
        value = _CEF_ESC.sub(r"\1", raw).strip()
        if key == "src":
            fields["source.ip"] = value
        elif key == "dst":
            fields["destination.ip"] = value
        elif key == "dpt":
            fields["destination.port"] = value
        elif key == "spt":
            fields["source.port"] = value
        elif key == "suser":
            fields["user.name"] = value
        elif key == "msg":
            fields["message"] = value
        elif key == "rt":
            fields["timestamp"] = value
        else:
            fields.setdefault(key, value)
    ts = parse_timestamp(fields.pop("timestamp")) if "timestamp" in fields else None
    return Parsed(fields, ts, "cef")


def _from_kv(pairs: list[tuple[str, str]], line: str) -> Parsed:
    """Interpreta uma linha de pares chave=valor."""
    fields: dict[str, Any] = {"message": line}
    for key, value in pairs:
        fields.setdefault(key, _unquote(value))
    return Parsed(fields, None, "kv")


def parse_record(text: str) -> Parsed:
    """Interpreta um registro bruto e devolve campos, instante e formato.

    Levanta ParseError apenas para entrada vazia ou nao textual; conteudo
    nao reconhecido vira `message` (texto livre), nunca erro.
    """
    if not isinstance(text, str):
        raise ParseError("registro precisa ser texto")
    line = text.strip()
    if not line:
        raise ParseError("registro vazio")
    if line.startswith("{"):
        try:
            data = json.loads(line)
        except json.JSONDecodeError:
            return Parsed({"message": line}, None, "text")
        if isinstance(data, dict):
            return _from_json(data)
        return Parsed({"message": line}, None, "text")
    if line.startswith("CEF:"):
        return _from_cef(line)
    if match := _SYSLOG.match(line):
        return _from_syslog(match, line)
    pairs = _KV.findall(line)
    if len(pairs) >= 3:
        return _from_kv(pairs, line)
    return Parsed({"message": line}, None, "text")
