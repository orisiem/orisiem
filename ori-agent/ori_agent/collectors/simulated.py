"""Coletor simulado: gera eventos sintéticos para teste e demonstração."""

from __future__ import annotations

import random
from typing import Any, Iterator

from .base import Collector, CollectorContext, raw_field

ACTIONS: dict[str, tuple[str, int, str]] = {
    "process_start": ("edr", 4, "edr.process"),
    "network_connect": ("edr", 5, "edr.network"),
    "file_write": ("edr", 5, "edr.file"),
    "logon": ("edr", 4, "edr.logon"),
    "logon_failed": ("edr", 6, "edr.logon"),
    "persistence_create": ("edr", 7, "edr.persistence"),
    "av_detection": ("security_tool", 8, "av"),
    "syslog_line": ("log", 3, "syslog"),
    "log_line": ("log", 2, "files"),
}

DEFAULT_ACTIONS = ("process_start", "network_connect", "logon", "av_detection")

PROCESS_NAMES = ("sh", "bash", "python3", "curl", "systemctl", "sshd", "cron", "node")
USERS = ("root", "svc_deploy", "svc_backup", "admin", "app")


class SimulatedCollector(Collector):
    name = "simulated"
    capabilities = ("simulated",)

    def __init__(self, ctx: CollectorContext) -> None:
        super().__init__(ctx)
        self._actions: list[str] = list(DEFAULT_ACTIONS)
        self._rate = 2
        self._counter = 0

    def on_configure(self) -> None:
        configured = [str(a) for a in (self.cfg_get("actions") or []) if str(a) in ACTIONS]
        self._actions = configured or list(DEFAULT_ACTIONS)
        self._rate = max(1, int(self.cfg_get("rate", 2)))
        self._poll_seconds = max(0.05, float(self.cfg_get("poll_seconds", 1.0)))

    def _build(self, action: str) -> dict[str, Any]:
        category, severity, module = ACTIONS[action]
        name = random.choice(PROCESS_NAMES)
        self._counter += 1
        body: dict[str, Any] = {
            "category": category,
            "module": module,
            "action": action,
            "source": "simulated",
            "severity": severity,
            "ts": self.ctx.now(),
            "user": {"name": random.choice(USERS)},
            "labels": {"collector": "simulated", "seq": str(self._counter)},
        }
        if action in ("process_start", "file_write", "persistence_create"):
            body["process"] = {
                "pid": random.randint(1000, 65000),
                "ppid": 1,
                "name": name,
                "cmdline": f"{name} --sim {self._counter}",
            }
        if action == "network_connect":
            body["network"] = {
                "dest_ip": f"198.51.100.{random.randint(1, 254)}",
                "dest_port": random.choice([80, 443, 22, 8443]),
                "proto": "tcp",
            }
        if action in ("file_write", "persistence_create"):
            body["file"] = {
                "path": "/etc/sim/" + random.choice(
                    ["cron.d/job", "systemd/unit.service", "authorized_keys"]
                )
            }
        if action in ("syslog_line", "log_line"):
            body["raw"] = raw_field(f"simulated {action} {self._counter}")
            body["file"] = {"path": "/var/log/sim/app.log"}
        if action == "av_detection":
            body["file"] = {"path": "/tmp/sim/sample.bin"}
            body["raw"] = raw_field("simulated detection")
        return body

    def collect(self) -> Iterator[dict[str, Any]]:
        for _ in range(self._rate):
            action = random.choice(self._actions)
            self.bump("events")
            yield self._build(action)