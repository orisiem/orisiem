#!/usr/bin/env python3
"""
SIEM + SOAR OSS — MVP executável (somente biblioteca padrão do Python 3.10+).

Pipeline: ingestão (JSONL / syslog / key=value / HTTP) -> normalização (estilo ECS)
-> correlação em janela deslizante -> alerta -> playbook (dry-run por padrão).

Segurança por desenho:
- Nenhuma ação destrutiva real é executada: adaptadores são simulados e auditáveis.
- Ações sensíveis (block_ip, disable_user) exigem aprovação explícita.
- Servidor HTTP escuta em 127.0.0.1 por padrão e aceita token via SIEM_TOKEN.
"""
from __future__ import annotations

import argparse
import hashlib
import ipaddress
import json
import os
import re
import sqlite3
import sys
import threading
from collections import Counter, defaultdict, deque
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Iterable, Optional

UTC = timezone.utc
MAX_LINE = 64 * 1024
MAX_BODY = 1024 * 1024

# --------------------------------------------------------------------------- #
# Utilidades
# --------------------------------------------------------------------------- #

def now_utc() -> datetime:
    """Instante atual em UTC."""
    return datetime.now(UTC)


def parse_ts(value: Any) -> datetime:
    """Aceita ISO-8601, epoch (s/ms) ou ausência (-> agora). Sempre UTC."""
    if value is None or value == "":
        return now_utc()
    if isinstance(value, (int, float)):
        ts = float(value)
        if ts > 10_000_000_000:  # milissegundos
            ts /= 1000.0
        return datetime.fromtimestamp(ts, UTC)
    text = str(value).strip().replace("Z", "+00:00")
    try:
        dt = datetime.fromisoformat(text)
    except ValueError:
        for fmt in ("%Y-%m-%d %H:%M:%S", "%d/%m/%Y %H:%M:%S"):
            try:
                dt = datetime.strptime(text, fmt)
                break
            except ValueError:
                continue
        else:
            return now_utc()
    return dt.replace(tzinfo=UTC) if dt.tzinfo is None else dt.astimezone(UTC)


def iso(dt: datetime) -> str:
    """Formata datetime em ISO-8601 UTC com sufixo Z."""
    return dt.astimezone(UTC).isoformat().replace("+00:00", "Z")


def valid_ip(value: Any) -> Optional[str]:
    """Valida e normaliza um IP; inválido devolve None."""
    try:
        return str(ipaddress.ip_address(str(value).strip()))
    except (ValueError, AttributeError):
        return None


def valid_port(value: Any) -> Optional[int]:
    """Valida porta 0–65535 como int; inválida devolve None."""
    try:
        port = int(value)
    except (TypeError, ValueError):
        return None
    return port if 0 <= port <= 65535 else None


def dig(obj: dict, *paths: str) -> Any:
    """Busca a primeira chave presente entre aliases planos ou aninhados (a.b)."""
    for path in paths:
        cur: Any = obj
        for part in path.split("."):
            if not isinstance(cur, dict) or part not in cur:
                cur = None
                break
            cur = cur[part]
        if cur not in (None, ""):
            return cur
    return None


def stable_id(*parts: Any) -> str:
    """ID curto e estável (SHA-256 truncado) das partes dadas."""
    raw = "|".join(str(p) for p in parts).encode("utf-8", "replace")
    return hashlib.sha256(raw).hexdigest()[:20]


# --------------------------------------------------------------------------- #
# Normalização (schema inspirado no Elastic Common Schema - ECS)
# --------------------------------------------------------------------------- #

AUTH_FAIL = {"authentication_failure", "login_failed", "failed_login", "auth_failure",
             "authentication_failed", "login_failure", "failed_password"}
AUTH_OK = {"authentication_success", "login_success", "successful_login", "auth_success",
           "accepted_password", "login_succeeded"}
DENY = {"deny", "denied", "block", "blocked", "drop", "dropped", "reject", "rejected"}
ALLOW = {"allow", "allowed", "accept", "accepted", "pass", "passed"}
SEVERITY_WORDS = {"info": 1, "informational": 1, "low": 3, "medium": 5,
                  "high": 7, "critical": 9, "alert": 7, "error": 5, "warning": 3}


def _severity(value: Any, default: int) -> int:
    """Converte severidade numérica (limitada a 0–10) ou textual para a escala do MVP."""
    if isinstance(value, (int, float)):
        return max(0, min(10, int(value)))
    return SEVERITY_WORDS.get(str(value).strip().lower(), default) if value else default


def normalize(raw: dict, raw_text: str, seq: int) -> dict:
    """Converte um registro bruto (dict) para o evento canônico."""
    ts = parse_ts(dig(raw, "@timestamp", "timestamp", "ts", "time", "event_time", "date"))
    action_in = str(dig(raw, "event.action", "action", "event_type", "type", "activity") or "").strip().lower()
    outcome_in = str(dig(raw, "event.outcome", "outcome", "result", "status") or "").strip().lower()
    dataset = str(dig(raw, "event.dataset", "dataset", "source_type", "log_source", "service") or "generic").lower()
    message = str(dig(raw, "message", "msg", "description") or raw_text)[:2000]

    category, action, outcome, severity = ["event"], action_in or "observed", outcome_in or "unknown", 1
    if action_in in AUTH_FAIL or (action_in in {"authentication", "login", "logon"} and outcome_in in {"failure", "failed", "denied"}):
        category, action, outcome, severity = ["authentication"], "authentication", "failure", 5
    elif action_in in AUTH_OK or (action_in in {"authentication", "login", "logon"} and outcome_in in {"success", "successful", "succeeded"}):
        category, action, outcome, severity = ["authentication"], "authentication", "success", 3
    elif action_in in DENY or (dataset in {"firewall", "network"} and outcome_in in DENY | {"failure"}):
        category, action, outcome, severity = ["network"], "connection_denied", "failure", 4
    elif action_in in ALLOW:
        category, action, outcome, severity = ["network"], "connection_allowed", "success", 1
    elif "auth" in dataset:
        category = ["authentication"]

    event: dict[str, Any] = {
        "@timestamp": iso(ts),
        "event": {
            "id": stable_id(seq, iso(ts), raw_text),
            "kind": "event",
            "category": category,
            "action": action,
            "outcome": outcome,
            "dataset": dataset,
            "severity": _severity(dig(raw, "event.severity", "severity", "level"), severity),
        },
        "source": {
            "ip": valid_ip(dig(raw, "source.ip", "src_ip", "source_ip", "src", "remote_ip", "client_ip", "ip")),
            "port": valid_port(dig(raw, "source.port", "src_port", "source_port", "sport")),
        },
        "destination": {
            "ip": valid_ip(dig(raw, "destination.ip", "dst_ip", "dest_ip", "destination_ip", "dst")),
            "port": valid_port(dig(raw, "destination.port", "dst_port", "dest_port", "destination_port", "dport")),
        },
        "user": {"name": dig(raw, "user.name", "user", "username", "account", "login")},
        "host": {"name": dig(raw, "host.name", "host", "hostname", "computer", "device")},
        "message": message,
        "tags": list(raw.get("tags", [])) if isinstance(raw.get("tags"), list) else [],
        "_ts": ts,  # interno; removido na serialização
    }
    if event["user"]["name"] is not None:
        event["user"]["name"] = str(event["user"]["name"])
    if event["host"]["name"] is not None:
        event["host"]["name"] = str(event["host"]["name"])
    return event


def public(event: dict) -> dict:
    """Cópia do evento sem as chaves internas (prefixo _), pronta para serializar."""
    return {k: v for k, v in event.items() if not k.startswith("_")}


# --------------------------------------------------------------------------- #
# Parsers de ingestão
# --------------------------------------------------------------------------- #

_SYSLOG = re.compile(
    r"^(?P<mon>[A-Z][a-z]{2})\s+(?P<day>\d{1,2})\s+(?P<hms>\d{2}:\d{2}:\d{2})\s+"
    r"(?P<host>\S+)\s+(?P<proc>[\w.\-/]+)(?:\[\d+\])?:\s*(?P<msg>.*)$")
_SSH_FAIL = re.compile(r"Failed password for (?:invalid user )?(?P<user>\S+) from (?P<ip>\S+) port (?P<port>\d+)")
_SSH_OK = re.compile(r"Accepted (?:password|publickey) for (?P<user>\S+) from (?P<ip>\S+) port (?P<port>\d+)")
_KV = re.compile(r"(\w+)=([^\s]+)")
_MONTHS = {m: i + 1 for i, m in enumerate(
    ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"])}


def parse_line(line: str, seq: int, year: Optional[int] = None) -> Optional[dict]:
    """Uma linha -> evento normalizado, ou None se vazia/inválida (quarentena)."""
    line = line.strip()
    if not line or len(line) > MAX_LINE:
        return None
    if line.startswith("{"):
        try:
            obj = json.loads(line)
        except json.JSONDecodeError:
            return None
        return normalize(obj, line, seq) if isinstance(obj, dict) else None

    m = _SYSLOG.match(line)
    if m:
        msg = m.group("msg")
        raw: dict[str, Any] = {"host": m.group("host"), "message": msg,
                               "dataset": "auth" if "sshd" in m.group("proc") else m.group("proc")}
        try:
            dt = datetime(year or now_utc().year, _MONTHS[m.group("mon")], int(m.group("day")),
                          *map(int, m.group("hms").split(":")), tzinfo=UTC)
            raw["timestamp"] = iso(dt)
        except (ValueError, KeyError):
            pass
        for regex, action in ((_SSH_FAIL, "authentication_failure"), (_SSH_OK, "authentication_success")):
            hit = regex.search(msg)
            if hit:
                raw.update(action=action, user=hit.group("user"),
                           src_ip=hit.group("ip"), src_port=hit.group("port"))
                break
        return normalize(raw, line, seq)

    kv = dict(_KV.findall(line))
    if len(kv) >= 2:  # ex.: action=deny src=1.2.3.4 dst=10.0.0.1 dport=22
        kv.setdefault("dataset", "firewall")
        kv.setdefault("message", line)
        return normalize(kv, line, seq)
    return None


# --------------------------------------------------------------------------- #
# Correlação
# --------------------------------------------------------------------------- #

@dataclass
class Rule:
    """Regra de correlação do MVP: janela, limiar, severidade, MITRE e playbook associado."""
    id: str
    name: str
    window_s: int
    threshold: int
    severity: str
    score: int
    mitre: str
    playbook: str


RULES = {
    "brute_force": Rule("SIEM-001", "Força bruta de autenticação", 300, 5, "high", 7,
                        "T1110 Brute Force", "pb_brute_force"),
    "success_after_failures": Rule("SIEM-002", "Sucesso após múltiplas falhas", 600, 3,
                                   "critical", 9, "T1078 Valid Accounts", "pb_compromise_suspected"),
    "port_scan": Rule("SIEM-003", "Varredura de portas (muitos denies)", 120, 10,
                      "medium", 5, "T1046 Network Service Discovery", "pb_port_scan"),
}


def _is_auth(event: dict, outcome: str) -> bool:
    """True se o evento é de autenticação com o desfecho dado (failure/success)."""
    e = event["event"]
    return "authentication" in e["category"] and e["outcome"] == outcome


class CorrelationEngine:
    """Janela deslizante em memória; dedup por (regra, entidade) com cooldown = janela."""

    def __init__(self, rules: dict[str, Rule] = RULES):
        """Prepara histórico, cooldowns e a maior janela entre as regras."""
        self.rules = rules
        self.history: deque[dict] = deque()
        self._last_alert: dict[tuple[str, str], datetime] = {}
        self._max_window = max(r.window_s for r in rules.values())

    def _prune(self, ts: datetime) -> None:
        """Descarta do histórico eventos fora da maior janela de correlação."""
        cutoff = ts - timedelta(seconds=self._max_window)
        while self.history and self.history[0]["_ts"] < cutoff:
            self.history.popleft()

    def _alert(self, rule: Rule, entity: dict, evidence: list[dict], ts: datetime,
               key_entity: Optional[dict] = None) -> Optional[dict]:
        # key_entity é a identidade estável p/ dedup (ex.: só o IP, sem a lista
        # crescente de portas, que mudaria a cada evento e furaria o cooldown).
        """Monta o alerta com evidências, ou None se a entidade ainda está em cooldown."""
        key = (rule.id, json.dumps(key_entity or entity, sort_keys=True))
        last = self._last_alert.get(key)
        if last and (ts - last).total_seconds() < rule.window_s:
            return None  # cooldown: evita tempestade de alertas duplicados
        self._last_alert[key] = ts
        evidence = sorted(evidence, key=lambda e: e["_ts"])
        return {
            "alert_id": "AL-" + stable_id(rule.id, key[1], iso(evidence[0]["_ts"])),
            "created_at": iso(ts),
            "rule": {"id": rule.id, "name": rule.name, "window_seconds": rule.window_s,
                     "threshold": rule.threshold, "mitre_attack": rule.mitre},
            "severity": rule.severity, "score": rule.score, "status": "new",
            "entity": entity, "count": len(evidence),
            "first_seen": iso(evidence[0]["_ts"]), "last_seen": iso(evidence[-1]["_ts"]),
            "evidence_event_ids": [e["event"]["id"] for e in evidence],
            "playbook": rule.playbook,
        }

    def add(self, event: dict) -> list[dict]:
        """Adiciona o evento e devolve alertas de força bruta, sucesso após falhas e varredura de portas."""
        ts: datetime = event["_ts"]
        self.history.append(event)
        self._prune(ts)
        alerts: list[dict] = []
        src, user = event["source"]["ip"], event["user"]["name"]

        def window(rule: Rule) -> list[dict]:
            """Eventos do histórico dentro da janela da regra até o instante atual."""
            start = ts - timedelta(seconds=rule.window_s)
            return [e for e in self.history if start <= e["_ts"] <= ts]

        if src and _is_auth(event, "failure"):
            rule = self.rules["brute_force"]
            hits = [e for e in window(rule) if _is_auth(e, "failure")
                    and e["source"]["ip"] == src and e["user"]["name"] == user]
            if len(hits) >= rule.threshold:
                a = self._alert(rule, {"source_ip": src, "user": user}, hits, ts)
                if a:
                    alerts.append(a)

        if src and _is_auth(event, "success"):
            rule = self.rules["success_after_failures"]
            hits = [e for e in window(rule) if _is_auth(e, "failure")
                    and e["source"]["ip"] == src and e["user"]["name"] == user]
            if len(hits) >= rule.threshold:
                a = self._alert(rule, {"source_ip": src, "user": user}, hits + [event], ts)
                if a:
                    alerts.append(a)

        if src and event["event"]["action"] == "connection_denied":
            rule = self.rules["port_scan"]
            hits = [e for e in window(rule) if e["event"]["action"] == "connection_denied"
                    and e["source"]["ip"] == src]
            ports = {e["destination"]["port"] for e in hits if e["destination"]["port"]}
            if len(ports) >= rule.threshold:
                a = self._alert(rule, {"source_ip": src, "distinct_ports": sorted(ports)},
                                hits, ts, key_entity={"source_ip": src})
                if a:
                    alerts.append(a)
        return alerts


# --------------------------------------------------------------------------- #
# SOAR: playbooks com aprovação e idempotência
# --------------------------------------------------------------------------- #

# (ação, exige_aprovação)
PLAYBOOKS: dict[str, list[tuple[str, bool]]] = {
    "pb_brute_force": [("collect_evidence", False), ("notify_soc", False),
                       ("block_ip", True), ("create_ticket", False)],
    "pb_compromise_suspected": [("collect_evidence", False), ("notify_soc", False),
                                ("disable_user", True), ("block_ip", True), ("create_ticket", False)],
    "pb_port_scan": [("collect_evidence", False), ("notify_soc", False),
                     ("block_ip", True), ("create_ticket", False)],
}


class PlaybookRunner:
    """Dry-run por padrão. 'Execução' é simulada (adaptador) e auditada; nunca bloqueia de fato."""

    def __init__(self):
        """Inicia idempotência (alerta:ação) e aprovações já consumidas."""
        self.done: set[str] = set()
        self.consumed_approvals: set[str] = set()

    def run(self, alert: dict, execute: bool = False,
            approved: Iterable[str] = (),
            approved_by: str = "") -> list[dict]:
        """Roda o playbook em dry-run/execução simulada com aprovação.

        Aprovação é de uso único: ``block_ip`` libera um alerta só;
        forma vinculada ``alert_id:block_ip`` libera só aquele alerta.
        Playbook desconhecido vira registro de erro, nunca silêncio.
        """
        approved = {str(a) for a in approved}
        playbook = alert.get("playbook", "")
        if playbook not in PLAYBOOKS:
            return [{
                "action_id": "ACT-" + stable_id(f"{alert.get('alert_id')}:unknown"),
                "alert_id": alert.get("alert_id"), "playbook": playbook,
                "action": None, "requires_approval": False,
                "status": "error_unknown_playbook",
                "target": alert.get("entity"), "at": iso(now_utc()),
            }]
        records = []
        for action, needs_approval in PLAYBOOKS[playbook]:
            key = f"{alert['alert_id']}:{action}"
            granted = None
            for candidate in (key, action):
                if candidate in approved and candidate not in self.consumed_approvals:
                    granted = candidate
                    break
            if key in self.done:
                status = "skipped_duplicate"
            elif not execute:
                status = "dry_run"
            elif needs_approval and granted is None:
                status = "pending_approval"
            else:
                status = "executed_simulated"
                self.done.add(key)
                if needs_approval and granted:
                    self.consumed_approvals.add(granted)
            records.append({
                "action_id": "ACT-" + stable_id(key), "alert_id": alert["alert_id"],
                "playbook": playbook, "action": action,
                "requires_approval": needs_approval, "status": status,
                "approval_satisfied": bool(granted) if needs_approval else None,
                "approved_by": approved_by or None if needs_approval else None,
                "target": alert["entity"], "at": iso(now_utc()),
            })
        return records


# --------------------------------------------------------------------------- #
# Persistência opcional (SQLite da stdlib) + pipeline
# --------------------------------------------------------------------------- #

class Store:
    """Persistência opcional em SQLite de eventos, alertas e ações (JSON por linha)."""
    def __init__(self, path: str):
        """Abre/cria o banco e as tabelas events/alerts/actions."""
        self.db = sqlite3.connect(path, check_same_thread=False)
        self.lock = threading.Lock()
        self.db.executescript("""
            CREATE TABLE IF NOT EXISTS events(id TEXT PRIMARY KEY, ts TEXT, body TEXT);
            CREATE TABLE IF NOT EXISTS alerts(id TEXT PRIMARY KEY, ts TEXT, body TEXT);
            CREATE TABLE IF NOT EXISTS actions(id TEXT PRIMARY KEY, ts TEXT, body TEXT);
        """)

    def _put(self, table: str, key: str, ts: str, body: dict) -> None:
        """Grava um registro JSON na tabela (ignora duplicata pela chave), com trava e commit."""
        if table not in {"events", "alerts", "actions"}:
            raise ValueError(f"tabela não permitida: {table!r}")
        with self.lock:
            self.db.execute(f"INSERT OR IGNORE INTO {table} VALUES (?,?,?)",
                            (key, ts, json.dumps(body, ensure_ascii=False)))
            self.db.commit()

    def event(self, e: dict) -> None:
        """Persiste o evento na forma pública (sem campos internos)."""
        self._put("events", e["event"]["id"], e["@timestamp"], public(e))

    def alert(self, a: dict) -> None:
        """Persiste o alerta pelo alert_id."""
        self._put("alerts", a["alert_id"], a["created_at"], a)

    def action(self, r: dict) -> None:
        """Persiste o registro de ação pelo action_id."""
        self._put("actions", r["action_id"], r["at"], r)


@dataclass
class Pipeline:
    """Pipeline do MVP: ingestão, correlação, playbooks, estatísticas e persistência opcional."""
    store: Optional[Store] = None
    execute_playbooks: bool = False
    approved: tuple[str, ...] = ()
    approved_by: str = ""
    engine: CorrelationEngine = field(default_factory=CorrelationEngine)
    runner: PlaybookRunner = field(default_factory=PlaybookRunner)
    stats: Counter = field(default_factory=Counter)
    alerts: list[dict] = field(default_factory=list)
    actions: list[dict] = field(default_factory=list)
    _seq: int = 0
    _lock: threading.Lock = field(default_factory=threading.Lock)

    def process_line(self, line: str) -> list[dict]:
        """Processa uma linha bruta (quarentena se inválida) e devolve os alertas novos."""
        with self._lock:
            self._seq += 1
            self.stats["ingested"] += 1
            event = parse_line(line, self._seq)
            if event is None:
                if line.strip():
                    self.stats["quarantined"] += 1
                return []
            return self._process_event(event)

    def process_obj(self, obj: dict) -> list[dict]:
        """Normaliza e processa um objeto já parseado, devolvendo os alertas novos."""
        with self._lock:
            self._seq += 1
            self.stats["ingested"] += 1
            return self._process_event(normalize(obj, json.dumps(obj), self._seq))

    def _process_event(self, event: dict) -> list[dict]:
        """Persiste, correlaciona, dispara playbooks dos alertas e atualiza estatísticas."""
        self.stats["parsed"] += 1
        if self.store:
            self.store.event(event)
        new_alerts = self.engine.add(event)
        for alert in new_alerts:
            self.stats["alerts"] += 1
            self.alerts.append(alert)
            if self.store:
                self.store.alert(alert)
            for record in self.runner.run(alert, self.execute_playbooks, self.approved,
                                          approved_by=self.approved_by):
                self.actions.append(record)
                self.stats[f"action_{record['status']}"] += 1
                if self.store:
                    self.store.action(record)
        return new_alerts

    def summary(self) -> dict:
        """Resumo com estatísticas, alertas e ações acumulados."""
        return {"stats": dict(self.stats), "alerts": self.alerts, "actions": self.actions}


# --------------------------------------------------------------------------- #
# Demo + HTTP + CLI
# --------------------------------------------------------------------------- #

def demo_lines() -> list[str]:
    """Linhas sintéticas de ataque (força bruta, sucesso, scan, syslog e linha quebrada)."""
    base = datetime(2026, 12, 25, 21, 0, 0, tzinfo=UTC)
    lines = []
    for i in range(6):  # força bruta + sucesso
        lines.append(json.dumps({
            "timestamp": iso(base + timedelta(seconds=20 * i)), "action": "login_failed",
            "src_ip": "203.0.113.10", "user": "admin", "host": "srv-01", "dataset": "auth",
            "message": "Failed password for admin"}))
    lines.append(json.dumps({
        "timestamp": iso(base + timedelta(seconds=150)), "action": "login_success",
        "src_ip": "203.0.113.10", "user": "admin", "host": "srv-01", "dataset": "auth"}))
    for i, port in enumerate([21, 22, 23, 25, 53, 80, 110, 143, 443, 445, 3389, 8080]):
        lines.append(f"timestamp={iso(base + timedelta(seconds=200 + i))} action=deny "
                     f"src=198.51.100.7 dst=10.0.0.5 dport={port}")
    lines.append("Dec 25 21:10:00 srv-01 sshd[123]: Failed password for invalid user root "
                 "from 192.0.2.55 port 51000 ssh2")
    lines.append("{linha quebrada")  # quarentena, sem derrubar o pipeline
    return lines


def serve(pipeline: Pipeline, host: str, port: int) -> None:
    """Sobe o servidor HTTP (POST /events, GET /health e /alerts) com token opcional via SIEM_TOKEN."""
    token = os.environ.get("SIEM_TOKEN", "")

    class Handler(BaseHTTPRequestHandler):
        """Handler HTTP do MVP: saúde, alertas e ingestão de eventos em JSON/linhas."""
        def log_message(self, *args):  # silencia log padrão
            """Silencia o log padrão do servidor HTTP."""

        def _send(self, code: int, payload: dict) -> None:
            """Responde JSON com código, Content-Type e Content-Length."""
            body = json.dumps(payload, ensure_ascii=False).encode()
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def _authorized(self) -> bool:
            """True se não há token configurado ou o header X-API-Token confere."""
            return not token or self.headers.get("X-API-Token") == token

        def do_GET(self):
            """GET /health (aberto) e /alerts (autorizado); demais rotas 401/404."""
            if self.path == "/health":
                self._send(200, {"status": "ok", "stats": dict(pipeline.stats)})
            elif self.path == "/alerts" and self._authorized():
                self._send(200, {"alerts": pipeline.alerts})
            else:
                self._send(401 if not self._authorized() else 404, {"error": "not found/unauthorized"})

        def do_POST(self):
            """POST /events: valida token/tamanho e ingere array JSON ou linhas, devolvendo 202."""
            if self.path != "/events":
                return self._send(404, {"error": "not found"})
            if not self._authorized():
                return self._send(401, {"error": "unauthorized"})
            length = int(self.headers.get("Content-Length") or 0)
            if length <= 0 or length > MAX_BODY:
                return self._send(413, {"error": "body vazio ou > 1 MiB"})
            text = self.rfile.read(length).decode("utf-8", "replace")
            new: list[dict] = []
            stripped = text.strip()
            if stripped.startswith("["):
                try:
                    items = json.loads(stripped)
                except json.JSONDecodeError:
                    return self._send(400, {"error": "JSON inválido"})
                for item in items if isinstance(items, list) else []:
                    if isinstance(item, dict):
                        new += pipeline.process_obj(item)
            else:
                for line in text.splitlines():
                    new += pipeline.process_line(line)
            self._send(202, {"accepted": True, "new_alerts": new,
                             "stats": dict(pipeline.stats)})

    print(f"SIEM MVP em http://{host}:{port}  (POST /events, GET /health, GET /alerts)",
          file=sys.stderr)
    ThreadingHTTPServer((host, port), Handler).serve_forever()


def _write_jsonl(path: Optional[str], rows: list[dict]) -> None:
    """Grava as linhas como JSONL no caminho dado, se houver caminho."""
    if path:
        Path(path).write_text("".join(json.dumps(r, ensure_ascii=False) + "\n" for r in rows),
                              encoding="utf-8")


def main(argv: Optional[list[str]] = None) -> int:
    """CLI do MVP (demo/ingest/serve); devolve o código de saída."""
    parser = argparse.ArgumentParser(description="SIEM+SOAR OSS — MVP (stdlib apenas)")
    sub = parser.add_subparsers(dest="cmd", required=True)

    def common(p):
        """Adiciona as opções comuns (banco, saídas, execução e aprovações) a um subcomando."""
        p.add_argument("--db", help="SQLite opcional para eventos/alertas/ações")
        p.add_argument("--alerts-out", help="grava alertas em JSONL")
        p.add_argument("--actions-out", help="grava auditoria de ações em JSONL")
        p.add_argument("--execute-playbooks", action="store_true",
                       help="executa (simulado); padrão é dry-run")
        p.add_argument("--approve", default="",
                       help="aprovações de uso único: block_ip,disable_user "
                            "ou alert_id:block_ip")
        p.add_argument("--approver", default="",
                       help="quem aprova (obrigatório com --approve; auditoria)")

    p_demo = sub.add_parser("demo", help="roda cenário sintético de ataque")
    common(p_demo)
    p_ing = sub.add_parser("ingest", help="ingere arquivo JSONL/syslog/kv ('-' = stdin)")
    p_ing.add_argument("path")
    common(p_ing)
    p_srv = sub.add_parser("serve", help="HTTP: POST /events")
    p_srv.add_argument("--host", default="127.0.0.1")
    p_srv.add_argument("--port", type=int, default=8765)
    common(p_srv)

    args = parser.parse_args(argv)
    if args.approve.strip() and not args.approver.strip():
        parser.error("--approve exige --approver identificado (auditoria)")
    pipeline = Pipeline(
        store=Store(args.db) if args.db else None,
        execute_playbooks=args.execute_playbooks,
        approved=tuple(a.strip() for a in args.approve.split(",") if a.strip()),
        approved_by=args.approver.strip(),
    )
    if args.cmd == "serve":
        serve(pipeline, args.host, args.port)
        return 0
    lines: Iterable[str]
    if args.cmd == "demo":
        lines = demo_lines()
    elif args.path == "-":
        lines = sys.stdin
    else:
        lines = Path(args.path).read_text(encoding="utf-8", errors="replace").splitlines()
    for line in lines:
        pipeline.process_line(line)
    _write_jsonl(args.alerts_out, pipeline.alerts)
    _write_jsonl(args.actions_out, pipeline.actions)
    print(json.dumps(pipeline.summary(), ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
