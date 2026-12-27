"""Normalizacao para o schema canonico (inspirado em ECS/OCSF)."""
from __future__ import annotations

from typing import Any, Mapping

#: nome canonico -> nomes de origem aceitos (ordem de preferencia)
ALIASES: dict[str, tuple[str, ...]] = {
    "source.ip": ("src_ip", "src", "source_ip", "client_ip", "remote_ip", "sourceip", "src.ip"),
    "destination.ip": ("dst_ip", "dest", "dest_ip", "destination_ip", "destinationip"),
    "source.port": ("src_port", "spt", "sourceport"),
    "destination.port": ("dst_port", "dest_port", "dpt", "destinationport"),
    "user.name": ("user", "username", "account", "userid", "targetuser", "actor.user.name"),
    "host.name": ("hostname", "host", "computer", "device_name", "device.hostname"),
    "process.name": ("process", "image", "exe", "processname"),
    "process.command_line": ("command_line", "cmdline", "command", "process.commandline"),
    "event.action": ("action", "activity", "event_type", "eventtype"),
    "event.outcome": ("outcome", "result", "status"),
    "event.code": ("event_id", "eventid"),
    "message": ("msg", "log", "description"),
    "network.transport": ("proto", "protocol"),
    "url.full": ("url", "uri", "request_url"),
    "file.hash.sha256": ("sha256", "hash_sha256"),
}

_OUTCOME_MAP = {
    "success": "success", "succeeded": "success", "ok": "success", "accepted": "success",
    "failure": "failure", "failed": "failure", "denied": "failure", "error": "failure",
}


def normalize(fields: Mapping[str, Any]) -> dict[str, Any]:
    """Aplica aliases, normaliza `event.outcome` e infere acao pela mensagem."""
    out: dict[str, Any] = dict(fields)

    for canonical, aliases in ALIASES.items():
        if canonical in out:
            continue
        for alias in aliases:
            if alias in out and out[alias] is not None:
                out[canonical] = out.pop(alias)
                break

    outcome = str(out.get("event.outcome", "")).strip().lower()
    if outcome:
        out["event.outcome"] = _OUTCOME_MAP.get(outcome, outcome)

    if not out.get("event.action"):
        message = str(out.get("message", "")).lower()
        if "failed" in message or "failure" in message:
            out["event.action"] = "logon"
            out.setdefault("event.outcome", "failure")
        elif "accepted" in message or "success" in message:
            out["event.action"] = "logon"
            out.setdefault("event.outcome", "success")

    return out
