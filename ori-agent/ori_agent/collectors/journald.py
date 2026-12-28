"""Coletor journald: journalctl fixo (sem shell) ou arquivo texto; cursor persistido."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
from datetime import datetime, timezone
from typing import Any, Iterator

from .base import Collector, CollectorContext, FileTailer, raw_field
from .syslog import SYSLOG_SEVERITY_MAP

MAX_LINES_PER_POLL = 5000
SUBPROCESS_TIMEOUT = 15


def _journal_ts(micros: Any, fallback: float) -> float:
    try:
        return int(micros) / 1_000_000.0
    except (TypeError, ValueError):
        return fallback


def _decode_message(value: Any) -> str:
    if isinstance(value, str):
        return value
    if isinstance(value, (list, tuple)):
        try:
            return bytes(int(v) & 0xFF for v in value).decode("utf-8", errors="replace")
        except (TypeError, ValueError):
            return ""
    if isinstance(value, bytes):
        return value.decode("utf-8", errors="replace")
    return "" if value is None else str(value)


class JournaldCollector(Collector):
    name = "journald"
    capabilities = ("os_journald",)

    def __init__(self, ctx: CollectorContext) -> None:
        super().__init__(ctx)
        self._units: list[str] = []
        self._since_minutes = 5
        self._use_journalctl = True
        self._cursor_key = f"journald:{ctx.host_id}"
        self._tailer: FileTailer | None = None

    def on_configure(self) -> None:
        self._units = [str(u) for u in (self.cfg_get("units") or [])]
        self._since_minutes = max(1, int(self.cfg_get("since_minutes", 5)))
        self._use_journalctl = bool(self.cfg_get("use_journalctl", True))
        self._poll_seconds = max(0.5, float(self.cfg_get("poll_seconds", 5.0)))
        path = self.cfg_get("path")
        self._tailer = (
            FileTailer(
                str(path), self.ctx.state,
                read_from_end=bool(self.cfg_get("read_from_end", True)),
                max_line_bytes=int(self.cfg_get("max_line_bytes", 16384)),
                key=f"journald:file:{path}",
            )
            if path
            else None
        )

    # ---------------------------------------------------------------- interno
    def _build_command(self) -> list[str]:
        cursor = self.ctx.state.get(self._cursor_key) if self.ctx.state is not None else None
        cmd = ["journalctl", "-o", "json", "--no-pager", "--quiet"]
        if cursor:
            cmd += ["--after-cursor", str(cursor)]
        else:
            cmd += ["--since", f"-{self._since_minutes}min", "-n", str(MAX_LINES_PER_POLL)]
        for unit in self._units:
            cmd += ["-u", unit]
        return cmd

    def _entry_to_body(self, entry: dict[str, Any]) -> dict[str, Any]:
        now = self.ctx.now()
        priority = entry.get("PRIORITY")
        try:
            priority_int = int(str(priority))
        except (TypeError, ValueError):
            priority_int = 6
        message = _decode_message(entry.get("MESSAGE"))
        identifier = entry.get("SYSLOG_IDENTIFIER") or entry.get("_COMM")
        unit = entry.get("_SYSTEMD_UNIT") or entry.get("UNIT")
        user = entry.get("_UID") or entry.get("_USER")
        pid = entry.get("_PID")
        host = entry.get("_HOSTNAME") or self.ctx.host_profile.get("name")
        ts = _journal_ts(entry.get("__REALTIME_TIMESTAMP"), now)
        labels: dict[str, Any] = {
            "collector": "journald",
            "priority": str(priority_int),
        }
        if unit:
            labels["unit"] = str(unit)
        if entry.get("_TRANSPORT"):
            labels["transport"] = str(entry["_TRANSPORT"])
        process: dict[str, Any] = {}
        if identifier:
            process["name"] = str(identifier)
        if pid:
            try:
                process["pid"] = int(pid)
            except (TypeError, ValueError):
                pass
        return {
            "category": "log",
            "module": "journald",
            "action": "journal_entry",
            "source": "os_journald",
            "severity": SYSLOG_SEVERITY_MAP.get(priority_int, 4),
            "ts": ts,
            "host": {"name": str(host)} if host else {},
            "user": {"name": str(user)} if user else {},
            "process": process,
            "raw": raw_field(message),
            "labels": labels,
        }

    def _collect_from_journalctl(self) -> Iterator[dict[str, Any]]:
        if not shutil.which("journalctl"):
            self.record_error("journalctl não encontrado no PATH")
            return
        cmd = self._build_command()
        env = {"PATH": "/usr/bin:/bin", "LANG": "C", "SYSTEMD_PAGER": ""}
        try:
            proc = subprocess.run(
                cmd, capture_output=True, timeout=SUBPROCESS_TIMEOUT, check=False, env=env
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            self.record_error(f"journalctl falhou: {exc}")
            return
        if proc.returncode != 0:
            self.record_error(f"journalctl retornou {proc.returncode}: {proc.stderr[:200]!r}")
            return

        cursor: str | None = None
        emitted = 0
        for line in proc.stdout.splitlines():
            if not line.strip():
                continue
            try:
                entry = json.loads(line.decode("utf-8", errors="replace"))
            except json.JSONDecodeError:
                continue
            if not isinstance(entry, dict):
                continue
            if entry.get("__CURSOR"):
                cursor = str(entry["__CURSOR"])
            self.bump("lines")
            emitted += 1
            yield self._entry_to_body(entry)
            if emitted >= MAX_LINES_PER_POLL:
                break

        if cursor and self.ctx.state is not None:
            self.ctx.state.set(self._cursor_key, cursor)

    def _collect_from_file(self) -> Iterator[dict[str, Any]]:
        if self._tailer is None:
            return
        result = self._tailer.read()
        for line in result.lines:
            now = self.ctx.now()
            try:
                entry = json.loads(line)
            except json.JSONDecodeError:
                self.bump("lines")
                yield {
                    "category": "log",
                    "module": "journald",
                    "action": "journal_entry",
                    "source": "os_journald",
                    "severity": 4,
                    "ts": now,
                    "raw": raw_field(line),
                    "labels": {"collector": "journald", "format": "text"},
                }
                continue
            if isinstance(entry, dict):
                self.bump("lines")
                yield self._entry_to_body(entry)

    # ----------------------------------------------------------------- coleta
    def collect(self) -> Iterator[dict[str, Any]]:
        if self._tailer is not None:
            yield from self._collect_from_file()
            return
        if self._use_journalctl:
            yield from self._collect_from_journalctl()