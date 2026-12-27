#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""ORI SIEM · Núcleo comum da rotina automática de atualização.

Somente biblioteca padrão (Python 3.10+). Fornece configuração, janelas de
execução, execução de comandos, auditoria, aprovações e notificações.
"""
from __future__ import annotations

import datetime as dt
import hashlib
import json
import os
import socket
import subprocess
import uuid
import urllib.error
import urllib.request
from pathlib import Path

try:
    from zoneinfo import ZoneInfo
except Exception:  # pragma: no cover
    ZoneInfo = None

ETC_DIR = Path(os.environ.get("ORI_UPDATE_ETC", "/etc/ori-update"))
STATE_DIR = Path(os.environ.get("ORI_UPDATE_STATE", "/var/lib/ori-update"))
LOG_DIR = Path(os.environ.get("ORI_UPDATE_LOG", "/var/log/ori-update"))
BACKUP_DIR = Path(os.environ.get("ORI_UPDATE_BACKUP", "/var/backups/ori-update"))

DEFAULTS: dict = {
    "site": "sede",
    "mode": "dry-run",
    "timezone": "America/Sao_Paulo",
    "windows": {
        "security": {"days": [1, 2, 3, 4, 5, 6, 7], "start": "02:00", "end": "04:00"},
        "siem": {"days": [7], "start": "03:00", "end": "05:00"},
        "agents": {"days": [3], "start": "03:00", "end": "05:00"},
        "reboot": {"days": [7], "start": "04:00", "end": "05:00"},
        "intel": {"days": [1, 2, 3, 4, 5, 6, 7], "start": "05:00", "end": "06:00"},
        "apts": {"days": [2], "start": "05:00", "end": "06:00"},
    },
    "system": {
        "security_only": True,
        "exclude_packages": [],
        "dpkg_options": ["--force-confdef", "--force-confold"],
        "reboot_requires_approval": True,
        "autoremove": False,
    },
    "siem": {
        "install_dir": "/opt/ori-siem",
        "repository": "",
        "ref": "main",
        "version_file": "VERSION",
        "services": [],
        "migrate_command": [],
        "backup_paths": [],
        "health_url": "",
        "health_expect_status": 200,
        "smoke_tests": [],
        "pre_update_hook": [],
        "post_update_hook": [],
    },
    "agents": {
        "inventory_file": str(ETC_DIR / "inventory.json"),
        "canary_group": "canario",
        "health_timeout_s": 20,
        "soak_seconds": 60,
        "max_parallel": 1,
    },
    "intel": {
        "data_dir": "/var/lib/ori-siem/intel",
        "epss_threshold": 0.10,
        "cvss_threshold": 7.0,
        "sources": {},
        "rules_bundle": {"enabled": False},
        "cti_feeds": [],
    },
    "apts": {
        "source_url": "",
        "data_dir": "/var/lib/ori-siem/apts",
        "rules_dir": "/var/lib/ori-siem/rules",
        "min_techniques_for_profile": 1,
    },
    "governance": {
        "owner_email": "",
        "report_webhook": "",
        "alert_webhook": "",
        "approval_ttl_hours": 72,
        "approvers": ["root", "admin"],
        "retention_days": 180,
    },
}


# ---------------------------------------------------------------- utilidades
def read_json(path, default=None):
    p = Path(path)
    if not p.exists():
        return default
    try:
        return json.loads(p.read_text(encoding="utf-8"))
    except Exception:
        return default


def write_json_atomic(path, data):
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    tmp = p.with_suffix(p.suffix + ".tmp")
    tmp.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
    os.replace(tmp, p)
    return p


def _merge(base, over):
    out = dict(base)
    for k, v in (over or {}).items():
        if isinstance(v, dict) and isinstance(out.get(k), dict):
            out[k] = _merge(out[k], v)
        else:
            out[k] = v
    return out


def load_config(path=None):
    p = Path(path or os.environ.get("ORI_UPDATE_CONFIG") or (ETC_DIR / "config.json"))
    return _merge(DEFAULTS, read_json(p, {}) or {})


def ensure_dirs():
    for d in (STATE_DIR, LOG_DIR, BACKUP_DIR, STATE_DIR / "audit", STATE_DIR / "outbox"):
        Path(d).mkdir(parents=True, exist_ok=True)


def tzinfo(name):
    if ZoneInfo is not None:
        try:
            return ZoneInfo(name)
        except Exception:
            pass
    return dt.timezone.utc


def now_local(cfg):
    return dt.datetime.now(tzinfo(cfg.get("timezone", "UTC")))


def iso(moment=None):
    return (moment or dt.datetime.now(dt.timezone.utc)).isoformat(timespec="seconds")


def sha256_file(path, chunk=1024 * 1024):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while True:
            b = f.read(chunk)
            if not b:
                break
            h.update(b)
    return h.hexdigest()


def sha256_text(text):
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


# ---------------------------------------------------------------- execução
def run(cmd, timeout=600, env=None, cwd=None, input_text=None):
    e = dict(os.environ)
    e.update({"LC_ALL": "C", "LANG": "C", "DEBIAN_FRONTEND": "noninteractive"})
    if env:
        e.update(env)
    label = cmd if isinstance(cmd, str) else " ".join(str(c) for c in cmd)
    try:
        p = subprocess.run(
            cmd, capture_output=True, text=True, timeout=timeout,
            env=e, cwd=cwd, input=input_text,
        )
        return {"cmd": label, "rc": p.returncode, "out": p.stdout or "",
                "err": p.stderr or "", "timeout": False}
    except subprocess.TimeoutExpired as exc:
        out = exc.stdout.decode() if isinstance(exc.stdout, bytes) else (exc.stdout or "")
        err = exc.stderr.decode() if isinstance(exc.stderr, bytes) else (exc.stderr or "")
        return {"cmd": label, "rc": 124, "out": out,
                "err": (err + f"\ntimeout após {timeout}s").strip(), "timeout": True}
    except FileNotFoundError as exc:
        return {"cmd": label, "rc": 127, "out": "", "err": str(exc), "timeout": False}


def run_shell(command, timeout=600, env=None, cwd=None):
    return run(["/bin/bash", "-lc", command], timeout=timeout, env=env, cwd=cwd)


# ---------------------------------------------------------------- janelas
def in_window(cfg, name, moment=None):
    w = (cfg.get("windows") or {}).get(name)
    if not w:
        return False, f"janela '{name}' não configurada"
    m = (moment or now_local(cfg)).astimezone(tzinfo(cfg.get("timezone", "UTC")))
    days = w.get("days") or [1, 2, 3, 4, 5, 6, 7]
    if m.isoweekday() not in days:
        return False, f"dia {m.isoweekday()} fora da janela '{name}'"
    start, end = w.get("start", "00:00"), w.get("end", "23:59")
    cur = m.strftime("%H:%M")
    inside = (start <= cur <= end) if start <= end else (cur >= start or cur <= end)
    return inside, f"{'dentro' if inside else 'fora'} da janela '{name}' ({start}-{end})"


# ---------------------------------------------------------------- auditoria
def audit(component, action, status, **fields):
    ensure_dirs()
    rec = {
        "ts": iso(),
        "host": socket.gethostname(),
        "component": component,
        "action": action,
        "status": status,
    }
    rec.update(fields)
    day = dt.datetime.now(dt.timezone.utc).date().isoformat()
    p = STATE_DIR / "audit" / f"{day}.jsonl"
    with p.open("a", encoding="utf-8") as f:
        f.write(json.dumps(rec, ensure_ascii=False, default=str) + "\n")
    return rec


def read_audit(day=None):
    day = day or dt.datetime.now(dt.timezone.utc).date().isoformat()
    p = STATE_DIR / "audit" / f"{day}.jsonl"
    if not p.exists():
        return []
    out = []
    for line in p.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            out.append(json.loads(line))
        except Exception:
            continue
    return out


# ---------------------------------------------------------------- notificações
def notify(cfg, subject, body, severity="info", component="", data=None):
    ensure_dirs()
    rec = {
        "ts": iso(),
        "subject": subject,
        "body": body,
        "severity": severity,
        "component": component,
        "site": cfg.get("site"),
        "data": data or {},
    }
    name = f"{dt.datetime.now(dt.timezone.utc).strftime('%Y%m%dT%H%M%S')}-{uuid.uuid4().hex[:8]}.json"
    p = STATE_DIR / "outbox" / name
    write_json_atomic(p, rec)
    hook = (cfg.get("governance") or {}).get("alert_webhook")
    if severity in ("critical", "error") and hook:
        try:
            req = urllib.request.Request(
                hook,
                data=json.dumps(rec).encode("utf-8"),
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=10) as resp:
                resp.read()
        except Exception as exc:
            audit(component or "governance", "notify_webhook", "error", error=str(exc))
    return p


# ---------------------------------------------------------------- aprovações
def _approvals_file():
    return STATE_DIR / "approvals.json"


def load_approvals():
    return read_json(_approvals_file(), {"requests": {}}) or {"requests": {}}


def save_approvals(data):
    write_json_atomic(_approvals_file(), data)


def fingerprint(component, action, payload=None):
    raw = json.dumps({"c": component, "a": action, "p": payload or {}},
                     sort_keys=True, ensure_ascii=False)
    return sha256_text(raw)


def request_approval(cfg, component, action, reason, payload=None, ttl_hours=None):
    ensure_dirs()
    data = load_approvals()
    fp = fingerprint(component, action, payload)
    for rec in data["requests"].values():
        if rec.get("fingerprint") == fp and rec.get("status") in ("pending", "approved"):
            return rec
    ttl = int(ttl_hours or (cfg.get("governance") or {}).get("approval_ttl_hours", 72))
    created = dt.datetime.now(dt.timezone.utc)
    rec = {
        "id": "apr-" + created.strftime("%Y%m%d") + "-" + uuid.uuid4().hex[:6],
        "component": component,
        "action": action,
        "reason": reason,
        "payload": payload or {},
        "fingerprint": fp,
        "status": "pending",
        "created_at": iso(created),
        "expires_at": iso(created + dt.timedelta(hours=ttl)),
        "decided_by": None,
        "decided_at": None,
        "consumed_at": None,
        "note": "",
    }
    data["requests"][rec["id"]] = rec
    save_approvals(data)
    audit(component, f"approval_request:{action}", "pending",
          approval_id=rec["id"], reason=reason, payload=rec["payload"])
    notify(cfg, f"[ORI] Aprovação necessária: {action}", reason,
           severity="warning", component=component, data={"approval_id": rec["id"]})
    return rec


def approval_status(cfg, component, action, payload=None):
    """Retorna (status, registro): approved|pending|expired|denied|consumed|none."""
    data = load_approvals()
    fp = fingerprint(component, action, payload)
    best = None
    changed = False
    for rec in data["requests"].values():
        if rec.get("fingerprint") != fp:
            continue
        if rec.get("status") == "pending" and rec.get("expires_at", "") < iso():
            rec["status"] = "expired"
            changed = True
        if best is None or rec.get("created_at", "") > best.get("created_at", ""):
            best = rec
    if changed:
        save_approvals(data)
    if best is None:
        return "none", None
    return best.get("status", "pending"), best


def consume_approval(approval_id, note="executado"):
    data = load_approvals()
    rec = data["requests"].get(approval_id)
    if not rec:
        return None
    rec["status"] = "consumed"
    rec["consumed_at"] = iso()
    if note:
        rec["note"] = (rec.get("note") or "") + ((" | " if rec.get("note") else "") + note)
    save_approvals(data)
    return rec


def decide_approval(approval_id, decision, by, note=""):
    data = load_approvals()
    rec = data["requests"].get(approval_id)
    if not rec:
        return None
    rec["status"] = "approved" if decision in ("approve", "aprovar") else "denied"
    rec["decided_by"] = by
    rec["decided_at"] = iso()
    rec["note"] = note
    save_approvals(data)
    return rec


def pending_approvals():
    data = load_approvals()
    return [r for r in data["requests"].values() if r.get("status") == "pending"]