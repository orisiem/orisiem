"""CLI do ORI AGENT: run, self-test, verify-audit, print-policy, version."""

from __future__ import annotations

import argparse
import gzip
import json
import logging
import os
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

from .audit import AuditLog
from .collectors import CollectorContext, FilesCollector, SimulatedCollector
from .config import Config, ConfigError, StateStore
from .correlate import CorrelationEngine
from .crypto import sign_bytes, sign_object, verify_bytes
from .ecs import build_event, validate_event
from .engine import AgentEngine
from .policy import PolicyError, PolicyManager, verify_policy
from .queue import DurableQueue
from .transport import backoff_delay
from .version import AGENT_VERSION, BUILD_DATE, PROTOCOL, SCHEMA


def _arg_config(args: argparse.Namespace) -> str | None:
    return getattr(args, "config_sub", None) or getattr(args, "config", None)


def _load_config(args: argparse.Namespace) -> Config:
    return Config.load(_arg_config(args))


def _configure_logging(config: Config) -> None:
    level = logging.ERROR if config.get("quiet_mode") else logging.INFO
    if str(config.get("log_level", "info")) == "debug":
        level = logging.DEBUG
    logging.basicConfig(
        level=level, stream=sys.stderr,
        format="%(asctime)s %(levelname)s ori-agent %(message)s",
    )


def _iso(offset_seconds: int) -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() + offset_seconds))


# ============================================================================ run
def cmd_run(args: argparse.Namespace) -> int:
    try:
        config = _load_config(args)
    except ConfigError as exc:
        print(json.dumps({"ok": False, "error": str(exc)}, ensure_ascii=False))
        return 2
    _configure_logging(config)
    engine = AgentEngine(config)
    engine.run_forever(duration=getattr(args, "duration", None))
    return 0


# ======================================================================== self-test
def _collector_smoke(checks: dict[str, Any], tmp: Path) -> None:
    ctx = CollectorContext(
        tenant_id="tnt_selftest", host_id="host_selftest",
        host_profile={"name": "localhost", "os": "linux", "ip": ["127.0.0.1"]},
        state=StateStore(tmp / "state.json"),
    )

    sim = SimulatedCollector(ctx)
    sim.configure({"actions": ["process_start", "network_connect"], "rate": 4, "poll_seconds": 0.5})
    events = list(sim.collect())
    checks["collector_simulated"] = len(events) >= 1

    log_file = tmp / "app.log"
    log_file.write_text("primeira linha\nsegunda linha\n", encoding="utf-8")
    files = FilesCollector(ctx)
    files.configure({"paths": [str(log_file)], "read_from_end": False, "poll_seconds": 0.1})
    file_events = list(files.collect())
    checks["collector_files"] = len(file_events) == 2
    # segunda leitura não deve repetir
    checks["collector_files_offset"] = list(files.collect()) == []


def cmd_self_test(args: argparse.Namespace) -> int:
    checks: dict[str, Any] = {}
    tmp = Path(tempfile.mkdtemp(prefix="ori-selftest-"))

    def check(name: str, fn) -> None:
        try:
            checks[name] = bool(fn())
        except Exception as exc:
            checks[name] = f"error:{type(exc).__name__}:{exc}"

    key = os.urandom(32)
    check("crypto", lambda: verify_bytes(key, b"abc", sign_bytes(key, b"abc")))

    def ecs_ok() -> bool:
        event = build_event(
            tenant_id="t", host_id="h", seq=1, category="log",
            module="files", action="log_line",
        )
        validate_event(event)
        return event["schema"] == SCHEMA

    check("ecs", ecs_ok)

    def policy_ok() -> bool:
        doc: dict[str, Any] = {
            "version": 1, "tenant_id": "tnt_t", "scope": {"type": "host", "id": "host_t"},
            "issued_at": _iso(-60), "expires_at": _iso(86400),
            "body": {"modules": {"files": {"enabled": True, "paths": []}}},
        }
        doc["signature"] = {
            "alg": "HMAC-SHA256", "key_id": "k1", "value": sign_object(key, doc),
        }
        verify_policy(doc, {"k1": key}, tenant_id="tnt_t")
        return True

    check("policy_signature", policy_ok)

    def correlate_ok() -> bool:
        engine = CorrelationEngine()
        engine.configure(
            [{
                "id": "R1", "name": "teste", "enabled": True, "severity": 6,
                "window_seconds": 60,
                "match": {"all": [{"field": "action", "op": "eq", "value": "process_start"}]},
                "threshold": {"count": 1, "group_by": ["host_id"]},
                "emit": {"action": "signal_raised"},
            }]
        )
        event = build_event(
            tenant_id="t", host_id="h", seq=2, category="edr",
            module="edr.process", action="process_start",
        )
        return len(engine.process(event)) == 1

    check("correlate", correlate_ok)

    def queue_ok() -> bool:
        queue = DurableQueue(tmp / "q.sqlite3")
        queue.enqueue(gzip.compress(b"{}\n"), 1)
        batches = queue.take(1)
        if not batches:
            return False
        queue.ack(batches[0]["id"])
        empty = queue.stats()["depth_batches"] == 0
        queue.close()
        return empty

    check("queue", queue_ok)

    def audit_ok() -> bool:
        audit = AuditLog(tmp / "audit.jsonl")
        audit.record("selftest", "write", "local", "ok")
        ok, lines, error = audit.verify()
        return ok and lines == 1 and error is None

    check("audit_chain", audit_ok)

    def backoff_ok() -> bool:
        delay = backoff_delay(5, base=2, cap=300)
        return 0 < delay <= 300

    check("backoff", backoff_ok)

    _collector_smoke(checks, tmp)

    ok = all(value is True for value in checks.values())
    print(json.dumps({"ok": ok, "version": AGENT_VERSION, "checks": checks}, ensure_ascii=False, indent=2))
    return 0 if ok else 1


# ===================================================================== verify-audit
def cmd_verify_audit(args: argparse.Namespace) -> int:
    try:
        config = _load_config(args)
    except ConfigError as exc:
        print(json.dumps({"ok": False, "error": str(exc)}, ensure_ascii=False))
        return 2
    audit = AuditLog(config.audit_path)
    ok, lines, error = audit.verify()
    print(json.dumps({"ok": ok, "lines": lines, "error": error, "path": str(config.audit_path)}, ensure_ascii=False))
    return 0 if ok else 1


# ===================================================================== print-policy
def cmd_print_policy(args: argparse.Namespace) -> int:
    try:
        config = _load_config(args)
    except ConfigError as exc:
        print(json.dumps({"ok": False, "error": str(exc)}, ensure_ascii=False))
        return 2
    manager = PolicyManager(config.policy_dir, config.tenant_id, config.policy_keys)
    try:
        version, body, docs = manager.resolve()
    except PolicyError as exc:
        print(json.dumps({"ok": False, "error": str(exc)}, ensure_ascii=False))
        return 2
    print(json.dumps({
        "ok": True,
        "tenant_id": config.tenant_id,
        "version": version,
        "sources": [d.get("scope") for d in docs],
        "body": body,
    }, ensure_ascii=False, indent=2))
    return 0


# ========================================================================= version
def cmd_version(args: argparse.Namespace) -> int:
    print(json.dumps({
        "name": "ORI AGENT",
        "version": AGENT_VERSION,
        "build_date": BUILD_DATE,
        "schema": SCHEMA,
        "protocol": PROTOCOL,
    }, ensure_ascii=False, indent=2))
    return 0


# ============================================================================ main
def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="ori-agent", description="ORI AGENT — agente universal único do ORI SIEM"
    )
    parser.add_argument("--config", dest="config", default=None, help="caminho do config.json")
    sub = parser.add_subparsers(dest="command")

    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--config", dest="config_sub", default=None, help="caminho do config.json")

    run = sub.add_parser("run", parents=[common], help="executa o agente em primeiro plano")
    run.add_argument("--duration", type=float, default=None, help="encerra após N segundos (teste)")
    run.set_defaults(func=cmd_run)

    sub.add_parser("self-test", parents=[common], help="testa os componentes internos").set_defaults(
        func=cmd_self_test
    )
    sub.add_parser(
        "verify-audit", parents=[common], help="verifica a cadeia da trilha de auditoria"
    ).set_defaults(func=cmd_verify_audit)
    sub.add_parser(
        "print-policy", parents=[common], help="mostra a política efetiva resolvida"
    ).set_defaults(func=cmd_print_policy)
    sub.add_parser("version", parents=[common], help="mostra versão e esquema").set_defaults(
        func=cmd_version
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if not getattr(args, "command", None):
        args.command = "run"
        args.func = cmd_run
        args.duration = None
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())