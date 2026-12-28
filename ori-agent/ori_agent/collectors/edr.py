"""Coletor de telemetria de endpoint (EDR): processo, rede, arquivo, logon, persistência.

Linux: leitura de /proc e de arquivo de autenticação (somente leitura).
Outros sistemas: modo simulado (`simulate: true`) ou silencioso.
"""

from __future__ import annotations

import os
import random
import re
from typing import Any, Iterator

from ..crypto import sha256_file
from .base import Collector, CollectorContext, FileTailer, decode_proc_net_address

MAX_PROC_SCAN = 400
MAX_DIR_ENTRIES = 200
LOGON_RE = re.compile(r"(?:Accepted \S+ for|session opened for user) (?P<user>[^\s(]+)")
LOGON_FAIL_RE = re.compile(
    r"(?:Failed \S+ for (?:invalid user )?|authentication failure;.*?rhost=\S+\s+user=)(?P<user>[^\s]+)"
)


class EdrCollector(Collector):
    name = "edr"
    capabilities = ("process", "network", "file", "logon", "persistence")

    SIM_PROCESSES = ("sh", "bash", "python3", "curl", "systemctl", "sshd", "cron", "node")

    def __init__(self, ctx: CollectorContext) -> None:
        super().__init__(ctx)
        self._signals: set[str] = set()
        self._simulate = False
        self._hash_mode = "off"
        self._hash_max_bytes = 50 * 1024 * 1024
        self._watch_paths: list[str] = []
        self._persistence_paths: list[str] = []
        self._auth_log: str | None = None
        self._seen_procs: dict[int, dict[str, Any]] = {}
        self._seen_sockets: set[str] = set()
        self._seen_files: dict[str, tuple[int, int]] = {}
        self._primed = False
        self._auth_tailer: FileTailer | None = None
        self._sim_counter = 0

    def on_configure(self) -> None:
        self._signals = {str(s) for s in (self.cfg_get("signals") or [])}
        self._simulate = bool(self.cfg_get("simulate", False))
        self._hash_mode = str(self.cfg_get("hash_mode", "off"))
        self._hash_max_bytes = int(self.cfg_get("hash_max_mb", 50)) * 1024 * 1024
        self._watch_paths = [str(p) for p in (self.cfg_get("watch_paths") or [])]
        self._persistence_paths = [str(p) for p in (self.cfg_get("persistence_paths") or [])]
        self._auth_log = str(self.cfg_get("auth_log")) if self.cfg_get("auth_log") else None
        self._poll_seconds = max(0.2, float(self.cfg_get("poll_seconds", 2.0)))

    # ================================================================== processo
    @staticmethod
    def _read_proc(pid: int) -> dict[str, Any] | None:
        try:
            with open(f"/proc/{pid}/stat", "r", encoding="utf-8", errors="replace") as fh:
                stat = fh.read()
        except OSError:
            return None
        try:
            lpar = stat.index("(")
            rpar = stat.rindex(")")
            comm = stat[lpar + 1 : rpar]
            rest = stat[rpar + 2 :].split()
            ppid = int(rest[1])
            starttime = int(rest[19])
        except (ValueError, IndexError):
            return None
        try:
            with open(f"/proc/{pid}/cmdline", "rb") as fh:
                cmdline = fh.read(4096).replace(b"\x00", b" ").decode("utf-8", errors="replace").strip()
        except OSError:
            cmdline = ""
        try:
            exe = os.readlink(f"/proc/{pid}/exe")
        except OSError:
            exe = ""
        uid = None
        try:
            with open(f"/proc/{pid}/status", "r", encoding="utf-8", errors="replace") as fh:
                for line in fh:
                    if line.startswith("Uid:"):
                        uid = int(line.split()[1])
                        break
        except (OSError, ValueError, IndexError):
            pass
        return {
            "pid": pid, "ppid": ppid, "comm": comm, "cmdline": cmdline,
            "exe": exe, "starttime": starttime, "uid": uid,
        }

    def _process_event(self, action: str, info: dict[str, Any], severity: int) -> dict[str, Any]:
        parent = self._seen_procs.get(int(info.get("ppid") or 0)) or {}
        process: dict[str, Any] = {
            "pid": info.get("pid"),
            "ppid": info.get("ppid"),
            "name": info.get("comm"),
            "cmdline": info.get("cmdline"),
            "exe": info.get("exe"),
            "parent_name": parent.get("comm"),
        }
        if action == "process_start" and self._hash_mode == "on_start_only" and info.get("exe"):
            process["sha256"] = sha256_file(str(info["exe"]), max_bytes=self._hash_max_bytes)
        return {
            "category": "edr",
            "module": "edr.process",
            "action": action,
            "source": "local_proc",
            "severity": severity,
            "process": process,
            "user": {"uid": info.get("uid")},
            "labels": {"collector": "edr", "signal": "process"},
        }

    def _scan_processes(self) -> Iterator[dict[str, Any]]:
        current: dict[int, dict[str, Any]] = {}
        try:
            entries = list(os.scandir("/proc"))
        except OSError:
            return
        for entry in entries:
            if not entry.name.isdigit():
                continue
            pid = int(entry.name)
            info = self._read_proc(pid)
            if info is not None:
                current[pid] = info

        if not self._primed:
            self._seen_procs = current
            self._primed = True
            return

        previous = self._seen_procs
        for pid, info in current.items():
            old = previous.get(pid)
            if old is not None and old.get("starttime") == info.get("starttime"):
                continue
            self.bump("process_start")
            yield self._process_event("process_start", info, 4)

        if bool(self.cfg_get("emit_exit", True)):
            for pid, info in previous.items():
                if pid not in current:
                    self.bump("process_stop")
                    yield self._process_event("process_stop", info, 2)

        self._seen_procs = current

    # ==================================================================== rede
    def _socket_owner_map(self) -> dict[str, str]:
        owners: dict[str, str] = {}
        try:
            entries = list(os.scandir("/proc"))
        except OSError:
            return owners
        scanned = 0
        for entry in entries:
            if not entry.name.isdigit():
                continue
            scanned += 1
            if scanned > MAX_PROC_SCAN:
                break
            pid = entry.name
            fd_dir = f"/proc/{pid}/fd"
            try:
                fds = os.listdir(fd_dir)
            except OSError:
                continue
            for fd in fds:
                try:
                    target = os.readlink(f"{fd_dir}/{fd}")
                except OSError:
                    continue
                if target.startswith("socket:["):
                    inode = target[8:-1]
                    if inode not in owners:
                        try:
                            with open(f"/proc/{pid}/comm", "r", encoding="utf-8", errors="replace") as fh:
                                owners[inode] = fh.read().strip()
                        except OSError:
                            owners[inode] = ""
        return owners

    def _scan_network(self) -> Iterator[dict[str, Any]]:
        owners: dict[str, str] | None = None
        for proto in ("tcp", "tcp6", "udp", "udp6"):
            try:
                with open(f"/proc/net/{proto}", "r", encoding="ascii", errors="replace") as fh:
                    lines = fh.readlines()[1:]
            except OSError:
                continue
            for line in lines:
                parts = line.split()
                if len(parts) < 10:
                    continue
                local, remote, state, inode = parts[1], parts[2], parts[3], parts[9]
                if state not in ("01", "02"):  # ESTABLISHED, SYN_SENT
                    continue
                key = f"{proto}:{local}:{remote}:{inode}"
                if key in self._seen_sockets:
                    continue
                self._seen_sockets.add(key)
                if owners is None:
                    owners = self._socket_owner_map()
                src_ip, src_port = decode_proc_net_address(local)
                dst_ip, dst_port = decode_proc_net_address(remote)
                self.bump("network_connect")
                yield {
                    "category": "edr",
                    "module": "edr.network",
                    "action": "network_connect",
                    "source": "local_proc",
                    "severity": 4,
                    "network": {
                        "src_ip": src_ip, "src_port": src_port,
                        "dest_ip": dst_ip, "dest_port": dst_port,
                        "proto": proto.rstrip("6"),
                    },
                    "process": {"name": owners.get(inode) or None},
                    "labels": {"collector": "edr", "signal": "network", "inode": inode},
                }
        if len(self._seen_sockets) > 5000:
            self._seen_sockets = set()

    # ============================================================ arquivo e persistência
    def _expand(self, base: str) -> list[str]:
        if os.path.isdir(base):
            out: list[str] = []
            try:
                for entry in os.scandir(base):
                    if entry.is_file():
                        out.append(entry.path)
                    if len(out) >= MAX_DIR_ENTRIES:
                        break
            except OSError:
                pass
            return out
        return [base] if os.path.isfile(base) else []

    def _scan_files(
        self, paths: list[str], action: str, severity: int, signal: str
    ) -> Iterator[dict[str, Any]]:
        if not paths:
            return
        emit_initial = bool(self.cfg_get("emit_initial", False))
        for base in paths:
            for path in self._expand(base):
                try:
                    st = os.stat(path)
                except OSError:
                    continue
                stamp = (int(st.st_mtime_ns), int(st.st_size))
                previous = self._seen_files.get(path)
                self._seen_files[path] = stamp
                if previous is None:
                    if not emit_initial:
                        continue
                elif previous == stamp:
                    continue
                self.bump(action)
                yield {
                    "category": "edr",
                    "module": f"edr.{signal}",
                    "action": action,
                    "source": "local_file",
                    "severity": severity,
                    "file": {"path": path, "size": int(st.st_size)},
                    "labels": {"collector": "edr", "signal": signal},
                }

    # ==================================================================== logon
    def _scan_logon(self) -> Iterator[dict[str, Any]]:
        path = self._auth_log
        if not path:
            for candidate in ("/var/log/auth.log", "/var/log/secure"):
                if os.path.isfile(candidate):
                    path = candidate
                    break
        if not path or not os.path.isfile(path):
            return
        if self._auth_tailer is None or self._auth_tailer.path != path:
            self._auth_tailer = FileTailer(
                path, self.ctx.state, read_from_end=True, key=f"edr:auth:{path}"
            )
        result = self._auth_tailer.read()
        for line in result.lines:
            match = LOGON_RE.search(line)
            if match:
                self.bump("logon")
                yield {
                    "category": "edr",
                    "module": "edr.logon",
                    "action": "logon",
                    "source": "local_file",
                    "severity": 4,
                    "user": {"name": match.group("user")},
                    "file": {"path": path},
                    "labels": {"collector": "edr", "signal": "logon"},
                }
                continue
            match = LOGON_FAIL_RE.search(line)
            if match:
                self.bump("logon_failed")
                yield {
                    "category": "edr",
                    "module": "edr.logon",
                    "action": "logon_failed",
                    "source": "local_file",
                    "severity": 6,
                    "user": {"name": match.group("user")},
                    "file": {"path": path},
                    "labels": {"collector": "edr", "signal": "logon"},
                }

    # ================================================================== simulado
    def _simulate_events(self) -> Iterator[dict[str, Any]]:
        pool: list[tuple[str, int, str]] = []
        if not self._signals or "process" in self._signals:
            pool += [("process_start", 4, "edr.process"), ("process_stop", 2, "edr.process")]
        if "network" in self._signals:
            pool += [("network_connect", 5, "edr.network")]
        if "file" in self._signals:
            pool += [("file_write_sensitive", 5, "edr.file")]
        if "logon" in self._signals:
            pool += [("logon", 4, "edr.logon"), ("logon_failed", 6, "edr.logon")]
        if "persistence" in self._signals:
            pool += [("persistence_create", 7, "edr.persistence")]
        if not pool:
            pool = [("process_start", 4, "edr.process")]

        rate = max(1, int(self.cfg_get("rate", 2)))
        for _ in range(rate):
            action, severity, module = random.choice(pool)
            name = random.choice(self.SIM_PROCESSES)
            body: dict[str, Any] = {
                "category": "edr",
                "module": module,
                "action": action,
                "source": "simulated",
                "severity": severity,
                "ts": self.ctx.now(),
                "process": {
                    "pid": random.randint(1000, 65000),
                    "ppid": 1,
                    "name": name,
                    "cmdline": f"{name} --sim {self._sim_counter}",
                },
                "user": {"name": f"user{random.randint(1, 20)}"},
                "labels": {"collector": "edr", "simulated": "true"},
            }
            if action == "network_connect":
                body["network"] = {
                    "dest_ip": f"198.51.100.{random.randint(1, 254)}",
                    "dest_port": random.choice([80, 443, 22, 8443]),
                    "proto": "tcp",
                }
            elif action in ("file_write_sensitive", "persistence_create"):
                body["file"] = {
                    "path": "/etc/sim/" + random.choice(
                        ["cron.d/job", "systemd/unit.service", "authorized_keys"]
                    )
                }
            self._sim_counter += 1
            yield body

    # ==================================================================== coleta
    def collect(self) -> Iterator[dict[str, Any]]:
        if self._simulate:
            yield from self._simulate_events()
            return
        if "process" in self._signals:
            yield from self._scan_processes()
        if "network" in self._signals:
            yield from self._scan_network()
        if "file" in self._signals:
            yield from self._scan_files(self._watch_paths, "file_write_sensitive", 5, "file")
        if "persistence" in self._signals:
            yield from self._scan_files(self._persistence_paths, "persistence_create", 7, "persistence")
        if "logon" in self._signals:
            yield from self._scan_logon()