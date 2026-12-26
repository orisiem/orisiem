"""Conectores de entrada (ingestão) e de saída (ações SOAR).

Segurança por padrão: ações externas/destrutivas rodam em
``dry_run=True`` até serem explicitamente liberadas; webhook só
aceita HTTPS com destino público; nenhum conector guarda credencial
em código — segredos vêm de variável de ambiente nomeada na
configuração.
"""
from __future__ import annotations

import ipaddress
import json
import os
import re
import socket
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable, Iterator
from urllib.parse import urlsplit

from .ingest import UniversalConnector, parse_any
from .models import Event

# ---------------------------- normalização
NORMALIZE_MAP = {
    "src_ip": "source.ip", "source_ip": "source.ip", "client_ip": "source.ip",
    "dst_ip": "destination.ip", "dest_ip": "destination.ip",
    "user": "user.name", "username": "user.name",
    "hostname": "host.name", "computer": "host.name",
    "action": "event.action", "activity": "event.action",
    "outcome": "event.outcome", "result": "event.outcome",
    "process": "process.name", "image": "process.name",
    "command_line": "process.command_line", "cmdline": "process.command_line",
    "msg": "message",
}


def normalize(event: Event) -> Event:
    """Normaliza o evento no local (schema canônico via ingest, ou aliases/inferência de logon) e o devolve."""
    if "ori.format" not in event.fields:
        result = parse_any(dict(event.fields), source=event.source)
        if result.event is not None:
            event.fields = result.event.fields
            event.timestamp = result.event.timestamp
            return event
    for old, new in NORMALIZE_MAP.items():
        if old in event.fields and new not in event.fields:
            event.fields[new] = event.fields.pop(old)
    action = str(event.get("event.action") or "").lower()
    message = str(event.get("message") or "").lower()
    if not action:
        if "failed" in message or "failure" in message:
            event.fields["event.action"] = "logon"
            event.fields.setdefault("event.outcome", "failure")
        elif "accepted" in message or "success" in message:
            event.fields["event.action"] = "logon"
            event.fields.setdefault("event.outcome", "success")
    return event


# ---------------------------- segurança de destino
_BLOCKED_NETS = tuple(
    ipaddress.ip_network(net)
    for net in (
        "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8",
        "169.254.0.0/16", "172.16.0.0/12", "192.0.0.0/24", "192.0.2.0/24",
        "192.168.0.0/16", "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24",
        "224.0.0.0/4", "240.0.0.0/4",
        "::/128", "::1/128", "fc00::/7", "fe80::/10", "ff00::/8",
    )
)


def is_blocked_ip(value: str) -> bool:
    """True para IP interno, loopback, link-local, multicast ou reservado."""
    try:
        parsed = ipaddress.ip_address(str(value).strip("[]"))
    except ValueError:
        return True
    if parsed.version == 6 and parsed.ipv4_mapped is not None:
        parsed = parsed.ipv4_mapped
    return any(parsed in net for net in _BLOCKED_NETS if parsed.version == net.version)


def assert_public_https(url: str) -> None:
    """Recusa URL não-HTTPS ou cujo host resolva para destino interno (anti-SSRF)."""
    parts = urlsplit(url)
    if parts.scheme != "https":
        raise ConnectorError("webhook exige URL https://")
    host = parts.hostname
    if not host:
        raise ConnectorError("webhook sem host válido")
    if host == "localhost" or host.endswith((".local", ".internal", ".localhost")):
        raise ConnectorError(f"webhook recusa host interno: {host}")
    if is_blocked_ip(host):
        raise ConnectorError(f"webhook recusa destino interno: {host}")
    try:
        infos = socket.getaddrinfo(host, parts.port or 443, type=socket.SOCK_STREAM)
    except OSError as exc:
        raise ConnectorError(f"não foi possível resolver o host {host!r}: {exc}") from exc
    for info in infos:
        if is_blocked_ip(str(info[4][0])):
            raise ConnectorError(f"webhook recusa destino interno: {info[4][0]}")


def _is_file_source(source: Any) -> bool:
    """True se ``source`` é caminho de arquivo existente; nunca levanta OSError."""
    if not isinstance(source, (str, Path)):
        return False
    text = str(source)
    if len(text) > 4096 or "\n" in text or "\r" in text:
        return False
    try:
        return Path(text).is_file()
    except OSError:
        return False


# ---------------------------- entrada
class JsonlConnector:
    """Lê eventos JSONL (1 JSON por linha) de arquivo ou iterável."""

    name = "jsonl"

    def read(self, source: str | Path | Iterable[str]) -> Iterator[Event]:
        """Gera eventos normalizados de arquivo, texto ou iterável de linhas JSONL; linha inválida vira campo message."""
        lines: Iterable[str]
        if _is_file_source(source):
            lines = Path(str(source)).read_text(encoding="utf-8").splitlines()
        elif isinstance(source, str):
            lines = source.splitlines()
        else:
            lines = source
        for line in lines:
            line = line.strip()
            if not line:
                continue
            try:
                data = json.loads(line)
            except json.JSONDecodeError:
                data = {"message": line}
            if isinstance(data, dict):
                yield normalize(Event.from_dict(data, source=self.name))


_SYMLOG = re.compile(
    r"^(?:<\d+>)?(?P<ts>\w{3}\s+\d+\s+[\d:]+|\d{4}-\d{2}-\d{2}T[\d:.]+(?:Z|[+-]\d{2}:?\d{2})?)\s+"
    r"(?P<host>\S+)\s+(?P<app>[\w.\-/]+)(?:\[\d+\])?:\s*(?P<message>.*)$"
)
_KV = re.compile(r"(\w+)=([^\s]+)")
_SSH_FAIL = re.compile(r"Failed password for (?:invalid user )?(\S+) from (\S+)")
_SSH_OK = re.compile(r"Accepted \w+ for (\S+) from (\S+)")


class SyslogConnector:
    """Parser syslog RFC3164/ISO + extração SSH e pares chave=valor."""

    name = "syslog"

    def parse_line(self, line: str) -> Event:
        """Converte uma linha syslog em Event, extraindo host, processo, SSH e pares chave=valor."""
        fields: dict[str, Any] = {"message": line.strip()}
        m = _SYMLOG.match(line.strip())
        if m:
            fields["host.name"] = m.group("host")
            fields["process.name"] = m.group("app")
            fields["message"] = m.group("message")
            ts_text = m.group("ts")
            try:
                fields["timestamp"] = datetime.fromisoformat(
                    ts_text.replace("Z", "+00:00")
                ).isoformat()
            except ValueError:
                pass  # "Dec 25 21:00:00" sem ano: usa hora de ingestão
        msg = str(fields["message"])
        if fail := _SSH_FAIL.search(msg):
            fields.update({"event.action": "logon", "event.outcome": "failure",
                           "user.name": fail.group(1), "source.ip": fail.group(2)})
        elif ok := _SSH_OK.search(msg):
            fields.update({"event.action": "logon", "event.outcome": "success",
                           "user.name": ok.group(1), "source.ip": ok.group(2)})
        for key, value in _KV.findall(msg):
            fields.setdefault(key, value)
        return normalize(Event.from_dict(fields, source=self.name))

    def read(self, source: str | Path | Iterable[str]) -> Iterator[Event]:
        """Gera eventos de arquivo, texto ou iterável de linhas syslog, ignorando linhas vazias."""
        lines: Iterable[str]
        if _is_file_source(source):
            lines = Path(str(source)).read_text(encoding="utf-8").splitlines()
        elif isinstance(source, str):
            lines = source.splitlines()
        else:
            lines = source
        for line in lines:
            if line.strip():
                yield self.parse_line(line)


# ---------------------------- saída (SOAR)
class ConnectorError(RuntimeError):
    """Erro de conector de saída (parâmetro inválido ou ação recusada)."""


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Recusa redirecionamentos: um 302 pode levar o POST a destino interno."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise ConnectorError(f"webhook não segue redirecionamento ({code})")


class WebhookConnector:
    """POST JSON p/ Slack/Teams/n8n/etc. Token via env, nunca no YAML."""

    name = "notify.webhook"

    def __init__(self, dry_run: bool = True, timeout: float = 10.0):
        """Configura simulação (dry_run) e timeout do POST."""
        self.dry_run, self.timeout = dry_run, timeout

    def run(self, params: dict[str, Any]) -> dict[str, Any]:
        """Simula ou envia o POST JSON (só HTTPS; token lido da variável de ambiente nomeada em token_env)."""
        url = str(params.get("url") or "")
        payload = {"text": params.get("text", ""), "alert": params.get("alert")}
        if self.dry_run:
            return {"status": "dry_run", "would_post_to": url or "(sem url)", "payload": payload}
        assert_public_https(url)
        headers = {"Content-Type": "application/json"}
        env_name = params.get("token_env")
        if env_name and os.environ.get(str(env_name)):
            headers["Authorization"] = f"Bearer {os.environ[str(env_name)]}"
        request = urllib.request.Request(
            url, data=json.dumps(payload).encode(), headers=headers, method="POST"
        )
        opener = urllib.request.build_opener(_NoRedirect)
        try:
            with opener.open(request, timeout=self.timeout) as resp:  # noqa: S310
                return {"status": "sent", "http_status": resp.status}
        except ConnectorError:
            raise
        except Exception as exc:  # noqa: BLE001
            raise ConnectorError(f"falha no webhook: {exc}") from exc


class FileConnector:
    """Grava JSONL local: notificação, ticket ou nota de caso."""

    def __init__(self, action: str, base_dir: str | Path = "saida-soar"):
        """Define o nome da ação e o diretório base dos arquivos JSONL de saída."""
        self.name, self.base_dir = action, Path(base_dir)

    def run(self, params: dict[str, Any]) -> dict[str, Any]:
        """Acrescenta o registro da ação ao JSONL local e devolve status, caminho e registro."""
        record = {
            "action": self.name,
            "recorded_at": datetime.now(timezone.utc).isoformat(),
            **{k: v for k, v in params.items() if k != "alert"},
            "alert_id": (params.get("alert") or {}).get("id"),
        }
        self.base_dir.mkdir(parents=True, exist_ok=True)
        base = self.base_dir.resolve()
        safe = re.sub(r"[^A-Za-z0-9_.-]", "_", self.name.replace(".", "_")) or "acao"
        path = (base / f"{safe}.jsonl").resolve()
        if not path.is_relative_to(base):
            raise ConnectorError(f"caminho fora do diretório base: {self.name!r}")
        with path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(record, ensure_ascii=False, default=str) + "\n")
        return {"status": "recorded", "path": str(path), "record": record}


class BlocklistConnector:
    """Bloqueio de IP via arquivo de blocklist (firewall consome depois).

    Não executa iptables/nftables direto: gera artefato auditável e
    reversível. ``dry_run`` apenas simula.
    """

    name = "firewall.block_ip"

    def __init__(self, dry_run: bool = True, path: str | Path = "saida-soar/blocklist.txt"):
        """Configura simulação (dry_run) e o arquivo de blocklist consumido pelo firewall."""
        self.dry_run, self.path = dry_run, Path(path)

    def run(self, params: dict[str, Any]) -> dict[str, Any]:
        """Valida o IP (recusa internos/loopback/multicast) e simula ou grava a entrada de bloqueio com TTL."""
        ip = str(params.get("ip") or "")
        try:
            parsed = ipaddress.ip_address(ip)
        except ValueError as exc:
            raise ConnectorError(f"IP inválido para bloqueio: {ip!r}") from exc
        # recusa só redes internas reais (RFC1918/loopback/link-local);
        # faixas de documentação (203.0.113.0/24 etc.) são bloqueáveis
        # para permitir teste ponta a ponta sem risco.
        internal = any(
            parsed in ipaddress.ip_network(net)
            for net in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16",
                        "127.0.0.0/8", "169.254.0.0/16", "::1/128", "fe80::/10", "fc00::/7")
            if parsed.version == ipaddress.ip_network(net).version
        )
        if internal or parsed.is_multicast or parsed.is_unspecified:
            raise ConnectorError(f"recusado bloquear IP interno/loopback: {ip}")
        try:
            minutes = int(params.get("minutes", 60))
        except (TypeError, ValueError):
            minutes = 60
        reason = re.sub(r"[\r\n]+", " ", str(params.get("reason", "soar"))).strip()[:80] or "soar"
        line = f"{ip} # ttl={minutes}m motivo={reason}"
        if self.dry_run:
            return {"status": "dry_run", "would_block": line}
        self.path.parent.mkdir(parents=True, exist_ok=True)
        existing = self.path.read_text(encoding="utf-8") if self.path.exists() else ""
        if ip not in existing:
            with self.path.open("a", encoding="utf-8") as fh:
                fh.write(line + "\n")
        return {"status": "blocked", "path": str(self.path), "entry": line}


class EnrichConnector:
    """Enriquecimento offline de IP (sem chamada externa)."""

    name = "enrich.ip"

    def run(self, params: dict[str, Any]) -> dict[str, Any]:
        """Classifica o escopo do IP (loopback/privado/reservado/público) sem chamada externa."""
        ip = str(params.get("ip") or "")
        try:
            parsed = ipaddress.ip_address(ip)
        except ValueError as exc:
            raise ConnectorError(f"IP inválido p/ enriquecimento: {ip!r}") from exc
        rfc1918 = any(
            parsed in ipaddress.ip_network(net)
            for net in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7")
            if parsed.version == ipaddress.ip_network(net).version
        )
        scope = (
            "loopback" if parsed.is_loopback else
            "privado" if rfc1918 else
            "reservado/documentacao" if not parsed.is_global else
            "publico"
        )
        return {"status": "ok", "ip": ip, "escopo": scope, "versao": parsed.version}


def default_registry(dry_run: bool = True, base_dir: str | Path = "saida-soar") -> dict[str, Any]:
    """Monta o registro padrão de conectores SOAR por nome de ação."""
    return {
        "notify.webhook": WebhookConnector(dry_run=dry_run),
        "notify.file": FileConnector("notify.file", base_dir),
        "ticket.create": FileConnector("ticket.create", base_dir),
        "case.add_note": FileConnector("case.add_note", base_dir),
        "firewall.block_ip": BlocklistConnector(dry_run=dry_run, path=Path(base_dir) / "blocklist.txt"),
        "host.isolate": _IsolateConnector(dry_run=dry_run),
        "enrich.ip": EnrichConnector(),
    }


class _IsolateConnector:
    """Isolamento de host: só simulação até existir agente EDR real."""

    name = "host.isolate"

    def __init__(self, dry_run: bool = True):
        """Configura o modo de simulação do isolamento de host."""
        self.dry_run = dry_run

    def run(self, params: dict[str, Any]) -> dict[str, Any]:
        """Valida params.host e devolve simulação/enfileiramento, sem isolar de fato (sem agente EDR)."""
        host = params.get("host")
        if not host:
            raise ConnectorError("host.isolate exige params.host")
        return {"status": "dry_run" if self.dry_run else "queued",
                "host": host, "nota": "aguarda conector EDR/agente (fora do MVP)"}
