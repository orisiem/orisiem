"""Acoes SOAR embutidas (allowlist) com dry-run por padrao.

Todas as acoes externas nascem em dry-run; para executar de verdade,
construa ``default_registry(dry_run=False)``. Nenhuma acao executa
comando de sistema, abre caminho fora do diretorio base ou guarda
segredo em codigo (o token vem de variavel de ambiente nomeada em
``token_env``).
"""
from __future__ import annotations

import ipaddress
import json
import os
import re
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .errors import ConnectorError
from .net import NoRedirect, check_public_https, is_internal_ip
from .soar import ActionRegistry


def _append_jsonl(base_dir: Path, name: str, record: dict[str, Any]) -> Path:
    """Acrescenta uma linha JSONL, confinada ao diretorio base."""
    base = base_dir.resolve()
    base.mkdir(parents=True, exist_ok=True)
    safe = re.sub(r"[^A-Za-z0-9_.-]", "_", name) or "acao"
    path = (base / f"{safe}.jsonl").resolve()
    if not path.is_relative_to(base):
        raise ConnectorError(f"caminho fora do diretorio base: {name!r}")
    with path.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(record, ensure_ascii=False, default=str) + "\n")
    return path


def _notify_file(params: dict[str, Any], base_dir: Path, name: str) -> dict[str, Any]:
    """Grava a acao como linha JSONL no diretorio base."""
    record = {"action": name, "recorded_at": datetime.now(timezone.utc).isoformat(),
              **{k: v for k, v in params.items() if k != "alert"}}
    path = _append_jsonl(base_dir, name, record)
    return {"status": "recorded", "path": str(path)}


def _webhook(params: dict[str, Any], dry_run: bool) -> dict[str, Any]:
    """Simula ou envia POST JSON (so https, destino publico, sem redirect)."""
    url = str(params.get("url") or "")
    payload = {"text": params.get("text", ""), "alert": params.get("alert")}
    if dry_run:
        return {"status": "dry_run", "would_post_to": url or "(sem url)", "payload": payload}
    check_public_https(url)
    headers = {"Content-Type": "application/json"}
    env_name = params.get("token_env")
    if env_name and os.environ.get(str(env_name)):
        headers["Authorization"] = f"Bearer {os.environ[str(env_name)]}"
    request = urllib.request.Request(
        url, data=json.dumps(payload).encode(), headers=headers, method="POST")
    opener = urllib.request.build_opener(NoRedirect)
    try:
        with opener.open(request, timeout=10.0) as resp:  # noqa: S310
            return {"status": "sent", "http_status": resp.status}
    except ConnectorError:
        raise
    except Exception as exc:  # noqa: BLE001
        raise ConnectorError(f"falha no webhook: {exc}") from exc


def _block_ip(params: dict[str, Any], dry_run: bool, path: Path) -> dict[str, Any]:
    """Valida o IP e simula ou grava a entrada de blocklist com TTL."""
    ip = str(params.get("ip") or "")
    try:
        parsed = ipaddress.ip_address(ip)
    except ValueError as exc:
        raise ConnectorError(f"IP invalido para bloqueio: {ip!r}") from exc
    if is_internal_ip(ip) or parsed.is_multicast or parsed.is_unspecified:
        raise ConnectorError(f"recusado bloquear IP interno/loopback: {ip}")
    try:
        minutes = int(params.get("minutes", 60))
    except (TypeError, ValueError):
        minutes = 60
    reason = re.sub(r"[\r\n]+", " ", str(params.get("reason", "soar"))).strip()[:80] or "soar"
    line = f"{ip} # ttl={minutes}m motivo={reason}"
    if dry_run:
        return {"status": "dry_run", "would_block": line}
    path.parent.mkdir(parents=True, exist_ok=True)
    existing = path.read_text(encoding="utf-8") if path.exists() else ""
    if ip not in existing:
        with path.open("a", encoding="utf-8") as fh:
            fh.write(line + "\n")
    return {"status": "blocked", "path": str(path), "entry": line}


def _enrich_ip(params: dict[str, Any]) -> dict[str, Any]:
    """Classifica o escopo do IP sem chamada externa."""
    ip = str(params.get("ip") or "")
    try:
        parsed = ipaddress.ip_address(ip)
    except ValueError as exc:
        raise ConnectorError(f"IP invalido p/ enriquecimento: {ip!r}") from exc
    if parsed.is_loopback:
        scope = "loopback"
    elif is_internal_ip(ip):
        scope = "privado"
    elif not parsed.is_global:
        scope = "reservado/documentacao"
    else:
        scope = "publico"
    return {"status": "ok", "ip": ip, "escopo": scope, "versao": parsed.version}


def _isolate(params: dict[str, Any], dry_run: bool) -> dict[str, Any]:
    """Valida params.host; so simula ate existir conector EDR real."""
    host = params.get("host")
    if not host:
        raise ConnectorError("host.isolate exige params.host")
    return {"status": "dry_run" if dry_run else "queued", "host": host,
            "nota": "aguarda conector EDR/agente"}


def default_registry(dry_run: bool = True, base_dir: str | Path = "saida-soar") -> ActionRegistry:
    """Registro padrao de acoes SOAR seguras (allowlist)."""
    base = Path(base_dir)
    registry = ActionRegistry(dry_run=dry_run)
    registry.register("notify.webhook", lambda p: _webhook(p, dry_run))
    registry.register("notify.file", lambda p: _notify_file(p, base, "notify.file"))
    registry.register("ticket.create", lambda p: _notify_file(p, base, "ticket.create"))
    registry.register("case.add_note", lambda p: _notify_file(p, base, "case.add_note"))
    registry.register("firewall.block_ip",
                      lambda p: _block_ip(p, dry_run, base / "blocklist.txt"))
    registry.register("host.isolate", lambda p: _isolate(p, dry_run))
    registry.register("enrich.ip", _enrich_ip)
    return registry
