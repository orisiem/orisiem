"""Conectores de entrada (ingestão) e de saída (ações SOAR).

Segurança por padrão: ações externas/destrutivas rodam em
``dry_run=True`` até serem explicitamente liberadas; webhook só
aceita HTTPS; nenhum conector guarda credencial em código — segredos
vêm de variável de ambiente nomeada na configuração.
"""
from __future__ import annotations

import ipaddress
import json
import math
import os
import re
import socket
import urllib.error
import urllib.request
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Iterable, Iterator
from urllib.parse import urlsplit

from .ingest import UniversalConnector, parse_any
from .models import Event
from .playbooks import sanitize_params

# ------------------------------------------------------------ normalização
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
    # normalização canônica completa (aliases, severidade, MITRE, OCSF)
    """Normaliza o evento no local (schema canônico via ingest, ou aliases/inferência de logon) e o devolve."""
    if "ori.format" not in event.fields:
        data = dict(event.fields)
        # Event.from_dict já extraiu o timestamp p/ event.timestamp:
        # sem reinjetá-lo, parse_any carimbaria "agora" e apagaria o
        # horário original do evento. Só injeta o explícito — sem ele,
        # parse_any ainda pode extrair timestamp embutido na mensagem.
        ts_keys = {"@timestamp", "timestamp", "event.created", "time",
                   "ts", "event_time", "created_at", "datetime"}
        if event.timestamp_explicit and not ts_keys.intersection(data):
            data["@timestamp"] = event.timestamp.isoformat()
        result = parse_any(data, source=event.source)
        if result.event is not None:
            event.fields = result.event.fields
            event.timestamp = result.event.timestamp
            event.timestamp_explicit = True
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


def _source_lines(source: str | Path | Iterable[str]) -> Iterable[str]:
    """Linhas de arquivo (Path ou caminho curto existente), texto ou iterável.

    Texto longo/multilinha nunca é testado como caminho: ``Path.exists()``
    com >4KiB levanta OSError (ENAMETOOLONG) e derrubaria o conector com
    uma única linha de log hostil (SEC1-06)."""
    if isinstance(source, Path):
        return source.read_text(encoding="utf-8").splitlines()
    if isinstance(source, str):
        if len(source) < 4096 and "\n" not in source and "\x00" not in source:
            try:
                if Path(source).is_file():
                    return Path(source).read_text(encoding="utf-8").splitlines()
            except OSError:
                pass  # não é caminho utilizável: tratar como texto
        return source.splitlines()
    return source


# ------------------------------------------------------------ entrada
class JsonlConnector:
    """Lê eventos JSONL (1 JSON por linha) de arquivo ou iterável."""

    name = "jsonl"

    def read(self, source: str | Path | Iterable[str]) -> Iterator[Event]:
        """Gera eventos normalizados de arquivo, texto ou iterável de linhas JSONL; linha inválida vira campo message."""
        lines = _source_lines(source)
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


_SYSLOG = re.compile(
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
        m = _SYSLOG.match(line.strip())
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
        lines = _source_lines(source)
        for line in lines:
            if line.strip():
                yield self.parse_line(line)


# ------------------------------------------------------------ saída (SOAR)
class ConnectorError(RuntimeError):
    """Erro de conector de saída (parâmetro inválido ou ação recusada)."""


_TOKEN_ENV_RE = re.compile(r"^(?:SIEM|ORI|SOC|WEBHOOK)_[A-Z0-9_]+$")
_PRIVATE_SUFFIXES = (".localhost", ".local", ".internal", ".home.arpa",
                     ".intranet", ".corp", ".lan")


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Recusa redirect: 3xx p/ http/interno contornaria a validação SSRF."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: ANN001, ANN202
        """Devolve None: urllib levanta HTTPError em vez de seguir o 3xx."""
        return None


class WebhookConnector:
    """POST JSON p/ Slack/Teams/n8n/etc. Token via env, nunca no YAML.

    Anti-SSRF (SEC1-01): fora do dry-run só HTTPS, sem credencial na URL,
    host público — IP literal não-global e hostname que resolve p/ rede
    não-global são recusados antes de conectar, e redirect não é seguido.
    Webhook interno legítimo exige ``allowed_hosts`` explícito do operador
    (construtor, nunca ``params`` de playbook/alerta). Risco residual:
    rebinding DNS entre a resolução de validação e a conexão (TOCTOU) —
    mitigação completa exige pin de IP com SNI/Host, fora do MVP.
    """

    name = "notify.webhook"

    def __init__(self, dry_run: bool = True, timeout: float = 10.0,
                 allowed_hosts: Iterable[str] = ()):
        """Configura simulação, timeout (0< t ≤60s) e hosts internos liberados."""
        if isinstance(timeout, bool) or not math.isfinite(float(timeout)) \
                or not 0 < float(timeout) <= 60:
            raise ConnectorError(f"timeout de webhook inválido: {timeout!r}")
        self.dry_run, self.timeout = dry_run, float(timeout)
        self.allowed_hosts = frozenset(
            str(h).strip().lower().rstrip(".") for h in allowed_hosts if str(h).strip())

    def _validate_url(self, url: str, resolve: bool = True) -> None:
        """Valida esquema/host/destino; levanta ConnectorError sem conectar."""
        if not url or len(url) > 2048 or any(ord(c) <= 0x20 for c in url):
            raise ConnectorError("webhook exige URL https:// válida")
        try:
            parts = urlsplit(url)
            port = parts.port
        except ValueError as exc:
            raise ConnectorError("webhook exige URL https:// válida") from exc
        if parts.scheme.lower() != "https" or not parts.hostname:
            raise ConnectorError("webhook exige URL https:// com host")
        if parts.username or parts.password:
            raise ConnectorError("webhook recusa credencial embutida na URL")
        if parts.fragment:
            raise ConnectorError("webhook recusa fragmento na URL")
        host = parts.hostname.lower().rstrip(".")
        if host in self.allowed_hosts:
            return
        if host == "localhost" or host.endswith(_PRIVATE_SUFFIXES):
            raise ConnectorError(f"webhook recusa destino interno: {host}")
        try:
            literal = ipaddress.ip_address(host)
        except ValueError:
            literal = None
        if literal is not None:
            if not literal.is_global:
                raise ConnectorError(f"webhook recusa destino não-público: {host}")
            return
        if not resolve:  # dry-run valida forma sem tocar DNS/rede
            return
        try:
            infos = socket.getaddrinfo(host, port or 443, proto=socket.IPPROTO_TCP)
        except OSError as exc:
            raise ConnectorError(f"webhook: DNS falhou p/ {host}") from exc
        if not infos:
            raise ConnectorError(f"webhook: DNS sem resultado p/ {host}")
        for info in infos:
            resolved = ipaddress.ip_address(info[4][0])
            if not resolved.is_global:
                raise ConnectorError(
                    f"webhook recusa {host} resolvendo p/ rede não-pública")

    def run(self, params: dict[str, Any]) -> dict[str, Any]:
        """Simula ou envia o POST JSON (HTTPS público; token_env fail-closed)."""
        url = str(params.get("url") or "")
        alert = params.get("alert")
        if isinstance(alert, dict):  # nunca manda contexto bruto p/ fora
            alert = {k: alert.get(k) for k in
                     ("id", "rule_id", "title", "severity",
                      "tenant_id", "environment") if k in alert}
        payload = {"text": str(params.get("text", ""))[:4000], "alert": alert}
        if self.dry_run:
            # Simulação valida a configuração (URL/token_env) p/ o erro
            # aparecer no dry-run, não só na execução real.
            self._validate_url(url, resolve=False)
            env_name = params.get("token_env")
            if env_name and not _TOKEN_ENV_RE.match(str(env_name)):
                raise ConnectorError(
                    f"token_env fora do padrão permitido: {env_name!r}")
            return {"status": "dry_run", "would_post_to": url,
                    "payload": payload,
                    "token_env_missing": bool(
                        env_name and not os.environ.get(str(env_name)))}
        self._validate_url(url)
        headers = {"Content-Type": "application/json"}
        env_name = params.get("token_env")
        if env_name:
            # Fail-closed: nome fora do padrão (ex.: AWS_SECRET_ACCESS_KEY)
            # exfiltraria segredo arbitrário p/ a URL; env ausente não pode
            # virar envio sem autenticação silencioso.
            if not _TOKEN_ENV_RE.match(str(env_name)):
                raise ConnectorError(f"token_env fora do padrão permitido: {env_name!r}")
            token = os.environ.get(str(env_name))
            if not token:
                raise ConnectorError(f"token_env {env_name} não definido no ambiente")
            headers["Authorization"] = f"Bearer {token}"
        body = json.dumps(payload, default=str).encode()
        if len(body) > 256 * 1024:
            raise ConnectorError("payload de webhook acima de 256 KiB")
        request = urllib.request.Request(url, data=body, headers=headers, method="POST")
        opener = urllib.request.build_opener(_NoRedirect())
        try:
            with opener.open(request, timeout=self.timeout) as resp:
                return {"status": "sent", "http_status": resp.status}
        except urllib.error.HTTPError as exc:
            raise ConnectorError(f"webhook respondeu HTTP {exc.code}") from exc
        except (urllib.error.URLError, OSError) as exc:
            raise ConnectorError(f"webhook falhou: {type(exc).__name__}") from exc


class FileConnector:
    """Grava JSONL local: notificação, ticket ou nota de caso.

    ``dry_run=True`` (padrão) não grava nada: devolve o registro que
    gravaria. Segredo em params é redigido antes de ir p/ arquivo.
    """

    def __init__(self, action: str, base_dir: str | Path = "saida-soar",
                 dry_run: bool = True):
        """Define ação, diretório base e simulação (dry_run não grava)."""
        self.name, self.base_dir, self.dry_run = action, Path(base_dir), dry_run

    def _safe_path(self) -> Path:
        """Arquivo sempre dentro de base_dir (SEC1-05).

        O nome da ação vira slug ``[A-Za-z0-9._-]``: caminho absoluto,
        ``../`` e separadores não escapam do base_dir; symlink prévio
        apontando p/ fora é recusado e a abertura usa O_NOFOLLOW."""
        slug = re.sub(r"[^A-Za-z0-9._-]+", "_", str(self.name)).strip(".")
        if not slug or slug in {".", ".."} or ".." in slug:
            raise ConnectorError(f"nome de ação inválido p/ arquivo: {self.name!r}")
        base = self.base_dir.resolve()
        path = base / (slug.replace(".", "_") + ".jsonl")
        if path.is_symlink() or path.resolve().parent != base:
            raise ConnectorError("arquivo de saída fora do base_dir (symlink/traversal)")
        return path

    def run(self, params: dict[str, Any]) -> dict[str, Any]:
        """Simula (dry_run) ou acrescenta o registro sanitizado ao JSONL local."""
        alert = params.get("alert")
        record = {
            "action": self.name,
            "recorded_at": datetime.now(timezone.utc).isoformat(),
            **sanitize_params({k: v for k, v in params.items() if k != "alert"}),
            "alert_id": alert.get("id") if isinstance(alert, dict) else None,
        }
        line = json.dumps(record, ensure_ascii=False, default=str)
        if len(line.encode()) > 64 * 1024:
            raise ConnectorError("registro SOAR acima de 64 KiB recusado")
        path = self._safe_path()
        if self.dry_run:
            return {"status": "dry_run", "path": str(path),
                    "would_record": record}
        self.base_dir.mkdir(parents=True, exist_ok=True)
        path = self._safe_path()
        flags = os.O_WRONLY | os.O_CREAT | os.O_APPEND | getattr(os, "O_NOFOLLOW", 0)
        with os.fdopen(os.open(path, flags, 0o600), "a", encoding="utf-8") as fh:
            fh.write(line + "\n")
        return {"status": "recorded", "path": str(path), "record": record}

    def rollback(self, params: dict[str, Any],
                 result: Any = None) -> dict[str, Any]:
        """Rollback de arquivo = registro de retratação (append-only)."""
        if self.dry_run:
            return {"status": "dry_run", "would_retract": self.name}
        return self.run({"retracts": self.name,
                         "alert": params.get("alert"),
                         "motivo": "rollback SOAR"})


class BlocklistConnector:
    """Bloqueio de IP via arquivo de blocklist (firewall consome depois).

    Não executa iptables/nftables direto: gera artefato auditável e
    reversível. ``dry_run`` apenas simula.
    """

    name = "firewall.block_ip"
    destructive = True

    def __init__(self, dry_run: bool = True, path: str | Path = "saida-soar/blocklist.txt"):
        """Configura simulação (dry_run) e o arquivo de blocklist consumido pelo firewall."""
        self.dry_run, self.path = dry_run, Path(path)

    # Redes nunca bloqueáveis (internas/loopback/link-local/CGNAT/reservadas).
    # Documentação (192.0.2/24, 198.51.100/24, 203.0.113/24, 2001:db8::/32)
    # segue bloqueável p/ teste ponta a ponta sem risco.
    _INTERNAL = tuple(ipaddress.ip_network(net) for net in (
        "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8",
        "169.254.0.0/16", "172.16.0.0/12", "192.0.0.0/24", "192.88.99.0/24",
        "192.168.0.0/16", "198.18.0.0/15", "240.0.0.0/4",
        "::/128", "::1/128", "64:ff9b:1::/48", "100::/64",
        "fc00::/7", "fe80::/10", "ff00::/8"))

    def run(self, params: dict[str, Any]) -> dict[str, Any]:
        """Valida IP/TTL, sanitiza o motivo e simula ou grava o bloqueio."""
        raw_ip = str(params.get("ip") or "").strip()
        if "%" in raw_ip:  # zone id (fe80::1%eth0) não é alvo de bloqueio
            raise ConnectorError(f"IP inválido para bloqueio: {raw_ip!r}")
        try:
            parsed = ipaddress.ip_address(raw_ip)
        except ValueError as exc:
            raise ConnectorError(f"IP inválido para bloqueio: {raw_ip!r}") from exc
        doc = tuple(ipaddress.ip_network(net) for net in (
            "192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "2001:db8::/32"))
        # is_private cobre IPv4-mapped/6to4/Teredo de endereço interno,
        # que a lista explícita sozinha não pegaria.
        if any(parsed.version == net.version and parsed in net
               for net in self._INTERNAL) \
                or (parsed.is_private and not any(
                    parsed.version == net.version and parsed in net for net in doc)) \
                or parsed.is_multicast or parsed.is_unspecified:
            raise ConnectorError(f"recusado bloquear IP interno/loopback: {raw_ip}")
        minutes_raw = params.get("minutes", 60)
        if isinstance(minutes_raw, bool):
            raise ConnectorError(f"minutes inválido: {minutes_raw!r}")
        try:
            minutes = int(minutes_raw)  # type: ignore[arg-type]
        except (TypeError, ValueError) as exc:
            raise ConnectorError(f"minutes inválido: {minutes_raw!r}") from exc
        if isinstance(minutes_raw, float) and not minutes_raw.is_integer() \
                or not 1 <= minutes <= 43_200:  # teto 30 dias
            raise ConnectorError(f"minutes fora de 1..43200: {minutes_raw!r}")
        # SEC1-04: motivo é texto de alerta/playbook — sem CR/LF/controle
        # ele não injeta uma segunda entrada (IP arbitrário) na blocklist.
        reason = re.sub(r"[\x00-\x1f\x7f]+", " ",
                        str(params.get("reason", "soar"))).strip()[:200] or "soar"
        ip = str(parsed)  # forma canônica, nunca o texto cru
        expires = datetime.now(timezone.utc) + timedelta(minutes=minutes)
        line = (f"{ip} # ttl={minutes}m expires={expires.isoformat()} "
                f"motivo={reason}")
        if self.dry_run:
            return {"status": "dry_run", "would_block": line,
                    "expires_at": expires.isoformat()}
        self.path.parent.mkdir(parents=True, exist_ok=True)
        if self.path.is_symlink():
            raise ConnectorError("blocklist é symlink: recusado")
        lines = self._live_lines()  # poda expirados a cada escrita
        updated = any(entry.split("#", 1)[0].strip() == ip for entry in lines)
        lines = [entry for entry in lines
                 if entry.split("#", 1)[0].strip() != ip] + [line]
        self._write_lines(lines)
        return {"status": "blocked", "path": str(self.path), "entry": line,
                "expires_at": expires.isoformat(), "updated": updated}

    def _live_lines(self, now: datetime | None = None) -> list[str]:
        """Linhas não expiradas da blocklist (sem expires = legada, mantém)."""
        if not self.path.exists():
            return []
        now = now or datetime.now(timezone.utc)
        live = []
        for entry in self.path.read_text(encoding="utf-8").splitlines():
            m = re.search(r"expires=(\S+)", entry)
            if m:
                try:
                    if datetime.fromisoformat(m.group(1)) <= now:
                        continue
                except ValueError:
                    pass
            if entry.strip():
                live.append(entry)
        return live

    def _write_lines(self, lines: list[str]) -> None:
        """Reescreve a blocklist atomicamente (tmp + replace, 0600)."""
        tmp = self.path.with_suffix(self.path.suffix + ".tmp")
        flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0)
        with os.fdopen(os.open(tmp, flags, 0o600), "w", encoding="utf-8") as fh:
            fh.write("".join(entry + "\n" for entry in lines))
        os.replace(tmp, self.path)

    def prune_expired(self) -> dict[str, Any]:
        """Remove bloqueios vencidos (TTL é aplicado, não só anotado)."""
        if self.dry_run:
            return {"status": "dry_run"}
        before = self.path.read_text(encoding="utf-8").splitlines() \
            if self.path.exists() else []
        live = self._live_lines()
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._write_lines(live)
        return {"status": "pruned", "removed": len(before) - len(live),
                "remaining": len(live)}

    def rollback(self, params: dict[str, Any],
                 result: Any = None) -> dict[str, Any]:
        """Desbloqueia o IP (rollback do passo firewall.block_ip)."""
        raw_ip = str(params.get("ip") or "").strip()
        try:
            ip = str(ipaddress.ip_address(raw_ip))
        except ValueError as exc:
            raise ConnectorError(f"IP inválido p/ desbloqueio: {raw_ip!r}") from exc
        if self.dry_run:
            return {"status": "dry_run", "would_unblock": ip}
        lines = self._live_lines()
        kept = [entry for entry in lines
                if entry.split("#", 1)[0].strip() != ip]
        self.path.parent.mkdir(parents=True, exist_ok=True)
        if self.path.is_symlink():
            raise ConnectorError("blocklist é symlink: recusado")
        self._write_lines(kept)
        return {"status": "unblocked", "ip": ip,
                "removed": len(lines) - len(kept)}


class EnrichConnector:
    """Enriquecimento offline de IP (sem chamada externa)."""

    name = "enrich.ip"

    def run(self, params: dict[str, Any]) -> dict[str, Any]:
        """Classifica o escopo do IP (loopback/privado/reservado/público) sem chamada externa."""
        ip = str(params.get("ip") or "").strip()
        if "%" in ip:
            raise ConnectorError(f"IP inválido p/ enriquecimento: {ip!r}")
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
        return {"status": "ok", "ip": str(parsed), "escopo": scope, "versao": parsed.version}


def default_registry(dry_run: bool = True, base_dir: str | Path = "saida-soar") -> dict[str, Any]:
    """Monta o registro padrão de conectores SOAR por nome de ação."""
    return {
        "notify.webhook": WebhookConnector(dry_run=dry_run),
        "notify.file": FileConnector("notify.file", base_dir, dry_run=dry_run),
        "ticket.create": FileConnector("ticket.create", base_dir, dry_run=dry_run),
        "case.add_note": FileConnector("case.add_note", base_dir, dry_run=dry_run),
        "firewall.block_ip": BlocklistConnector(dry_run=dry_run, path=Path(base_dir) / "blocklist.txt"),
        "host.isolate": _IsolateConnector(dry_run=dry_run),
        "enrich.ip": EnrichConnector(),
        "iam.disable_access_key": _SimulatedConnector(
            "iam.disable_access_key", dry_run, ("user",)),
        "iam.disable_user": _SimulatedConnector(
            "iam.disable_user", dry_run, ("user",)),
        "email.quarantine": _SimulatedConnector(
            "email.quarantine", dry_run, ("sender",)),
        "vuln.create_remediation": FileConnector(
            "vuln.create_remediation", base_dir, dry_run=dry_run),
        "firewall.unblock_ip": _UnblockConnector(
            dry_run=dry_run, path=Path(base_dir) / "blocklist.txt"),
    }


_TARGET_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._@\-]{0,253}$")


class _UnblockConnector(BlocklistConnector):
    """Desbloqueio explícito (passo normal exige aprovação; rollback não)."""

    name = "firewall.unblock_ip"

    def run(self, params: dict[str, Any]) -> dict[str, Any]:
        """Remove o IP da blocklist (ou simula em dry_run)."""
        return self.rollback(params)


class _IsolateConnector:
    """Isolamento de host: só simulação até existir agente EDR real.

    Fora do dry-run falha fechado: devolver "queued" sem fila real
    faria o SOC acreditar que o host foi isolado.
    """

    name = "host.isolate"
    destructive = True

    def __init__(self, dry_run: bool = True):
        """Configura o modo de simulação do isolamento de host."""
        self.dry_run = dry_run

    def run(self, params: dict[str, Any]) -> dict[str, Any]:
        """Valida host; simula em dry_run e recusa execução real sem EDR."""
        host = params.get("host")
        if not isinstance(host, str) or not _TARGET_RE.match(host.strip()):
            raise ConnectorError("host.isolate exige params.host válido")
        if not self.dry_run:
            raise ConnectorError(
                "host.isolate sem conector EDR/agente: execução real "
                "indisponível (nada foi isolado)")
        return {"status": "dry_run", "host": host.strip(),
                "nota": "simulação; aguarda conector EDR/agente"}


class _SimulatedConnector:
    """Ação destrutiva simulada/auditável até existir conector real.

    Valida os parâmetros obrigatórios e simula em dry_run; fora dele
    falha fechado em vez de fingir fila ("queued") sem conector real.
    """

    destructive = True

    def __init__(self, name: str, dry_run: bool, required: tuple[str, ...]):
        """Define nome da ação, modo simulação e parâmetros obrigatórios."""
        self.name, self.dry_run, self.required = name, dry_run, required

    def run(self, params: dict[str, Any]) -> dict[str, Any]:
        """Valida parâmetros; simula em dry_run, recusa execução real."""
        for name in self.required:
            value = params.get(name)
            if not isinstance(value, str) or not _TARGET_RE.match(value.strip()):
                raise ConnectorError(f"{self.name} exige params.{name} válido")
        if not self.dry_run:
            raise ConnectorError(
                f"{self.name} sem conector real: execução indisponível "
                "(nada foi executado)")
        return {"status": "dry_run", "action": self.name,
                "params": sanitize_params(
                    {k: v for k, v in params.items() if k != "alert"}),
                "nota": "simulação; aguarda conector real"}
