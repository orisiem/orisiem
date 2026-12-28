"""Coletor de inventário: hardware, software, serviços e portas em escuta."""

from __future__ import annotations

import json
import os
import platform
import shutil
import socket
import subprocess
from typing import Any, Iterator

from ..crypto import canonical_bytes, sha256_hex
from ..ecs import now_iso
from .base import Collector, CollectorContext, decode_proc_net_address

SUBPROCESS_TIMEOUT = 15
MAX_SOFTWARE = 3000
MAX_SERVICES = 1000
MAX_PORTS = 500
MAX_DISKS = 50
REAL_FSTYPES = {"ext2", "ext3", "ext4", "xfs", "btrfs", "vfat", "ntfs", "zfs", "f2fs"}


# ============================================================================
# leituras do sistema (somente leitura, comandos fixos, sem shell)
# ============================================================================

def _cpu_model() -> str | None:
    try:
        with open("/proc/cpuinfo", "r", encoding="utf-8", errors="replace") as fh:
            for line in fh:
                if line.lower().startswith("model name"):
                    return line.split(":", 1)[1].strip()
    except OSError:
        pass
    return platform.processor() or None


def _memory_mb() -> int | None:
    try:
        with open("/proc/meminfo", "r", encoding="utf-8", errors="replace") as fh:
            for line in fh:
                if line.startswith("MemTotal:"):
                    return int(line.split()[1]) // 1024
    except (OSError, ValueError, IndexError):
        pass
    return None


def _disk_info() -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    seen: set[str] = set()
    try:
        with open("/proc/mounts", "r", encoding="utf-8", errors="replace") as fh:
            lines = fh.readlines()
    except OSError:
        return out
    for line in lines:
        parts = line.split()
        if len(parts) < 3:
            continue
        device, mount, fstype = parts[0], parts[1], parts[2]
        if fstype not in REAL_FSTYPES or not device.startswith("/dev/"):
            continue
        if device in seen:
            continue
        seen.add(device)
        try:
            usage = shutil.disk_usage(mount)
        except OSError:
            continue
        out.append({
            "device": device, "mount": mount, "fstype": fstype,
            "total_bytes": int(usage.total), "free_bytes": int(usage.free),
        })
        if len(out) >= MAX_DISKS:
            break
    return out


def _run_fixed(cmd: list[str]) -> str | None:
    env = {"PATH": "/usr/bin:/bin:/usr/sbin:/sbin", "LANG": "C"}
    try:
        proc = subprocess.run(
            cmd, capture_output=True, timeout=SUBPROCESS_TIMEOUT, check=False, env=env
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    if proc.returncode != 0:
        return None
    return proc.stdout.decode("utf-8", errors="replace")


def _software_info() -> list[dict[str, str]]:
    out: list[dict[str, str]] = []
    if shutil.which("dpkg-query"):
        text = _run_fixed(["dpkg-query", "-W", "-f=${Package}\t${Version}\n"]) or ""
        for line in text.splitlines():
            parts = line.split("\t")
            if len(parts) >= 2:
                out.append({"name": parts[0], "version": parts[1]})
            if len(out) >= MAX_SOFTWARE:
                break
        return out
    if shutil.which("rpm"):
        text = _run_fixed(["rpm", "-qa", "--qf", "%{NAME}\t%{VERSION}-%{RELEASE}\n"]) or ""
        for line in text.splitlines():
            parts = line.split("\t")
            if len(parts) >= 2:
                out.append({"name": parts[0], "version": parts[1]})
            if len(out) >= MAX_SOFTWARE:
                break
        return out
    return out


def _service_info() -> list[str]:
    if not shutil.which("systemctl"):
        return []
    text = _run_fixed([
        "systemctl", "list-units", "--type=service", "--state=running",
        "--no-pager", "--plain", "--no-legend", "--no-color",
    ]) or ""
    out: list[str] = []
    for line in text.splitlines():
        token = line.strip().split(" ")[0] if line.strip() else ""
        if token and token.endswith(".service"):
            out.append(token)
        if len(out) >= MAX_SERVICES:
            break
    return out


def _port_info() -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    seen: set[tuple[str, str, int]] = set()
    for proto in ("tcp", "tcp6", "udp", "udp6"):
        try:
            with open(f"/proc/net/{proto}", "r", encoding="ascii", errors="replace") as fh:
                lines = fh.readlines()[1:]
        except OSError:
            continue
        for line in lines:
            parts = line.split()
            if len(parts) < 4:
                continue
            state = parts[3]
            if proto.startswith("tcp") and state != "0A":  # LISTEN
                continue
            if proto.startswith("udp") and state != "07":  # UNCONN
                continue
            address, port = decode_proc_net_address(parts[1])
            base_proto = proto.rstrip("6")
            key = (base_proto, address, port)
            if key in seen:
                continue
            seen.add(key)
            out.append({"proto": base_proto, "address": address, "port": port})
            if len(out) >= MAX_PORTS:
                return out
    return out


# ============================================================================
# coletor
# ============================================================================

class InventoryCollector(Collector):
    name = "inventory"
    capabilities = ("inventory",)

    def __init__(self, ctx: CollectorContext) -> None:
        super().__init__(ctx)
        self._interval = 86400.0
        self._last = 0.0
        self._fingerprint: str | None = None

    def on_configure(self) -> None:
        self._interval = max(60.0, float(self.cfg_get("interval_seconds", 86400)))
        self._poll_seconds = max(1.0, float(self.cfg_get("poll_seconds", 30.0)))

    def snapshot(self, fingerprint: str) -> dict[str, Any]:
        now = self.ctx.now()
        return {
            "collected_at": now_iso(now),
            "fingerprint": fingerprint,
            "host": {
                "name": socket.gethostname(),
                "os": platform.system().lower(),
                "kernel": platform.release(),
                "arch": platform.machine(),
            },
            "hardware": {
                "cpu_count": os.cpu_count(),
                "cpu_model": _cpu_model(),
                "memory_mb": _memory_mb(),
                "disks": _disk_info(),
            },
            "software": _software_info(),
            "services": _service_info(),
            "ports": _port_info(),
        }

    def collect(self) -> Iterator[dict[str, Any]]:
        now = self.ctx.now()
        ports = _port_info()
        services = _service_info()
        fingerprint = sha256_hex(canonical_bytes({"ports": ports, "services": services}))[:32]

        due = (not self._last) or (now - self._last) >= self._interval
        if not due and fingerprint == self._fingerprint:
            return

        self._last = now
        self._fingerprint = fingerprint
        data = self.snapshot(fingerprint)
        data["ports"] = ports
        data["services"] = services
        self.bump("snapshots")
        yield {
            "category": "inventory",
            "module": "inventory",
            "action": "inventory_snapshot",
            "source": "local_inventory",
            "severity": 1,
            "ts": now,
            "inventory": data,
            "labels": {"collector": "inventory", "trigger": "interval" if due else "change"},
        }