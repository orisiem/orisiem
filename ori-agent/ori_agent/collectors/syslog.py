"""Coletor syslog (real): listener UDP/TCP e arquivo, RFC5424 e RFC3164."""

from __future__ import annotations

import queue as queuelib
import re
import socket
import threading
import time
from datetime import datetime, timezone
from typing import Any, Iterator

from .base import Collector, CollectorContext, FileTailer, raw_field

MAX_QUEUE = 10000
MAX_DRAIN_PER_POLL = 1000

# severidade syslog (0..7) → severidade ORI (0..10)
SYSLOG_SEVERITY_MAP = {0: 10, 1: 9, 2: 8, 3: 7, 4: 6, 5: 5, 6: 4, 7: 2}

FACILITIES = {
    0: "kern", 1: "user", 2: "mail", 3: "daemon", 4: "auth", 5: "syslog",
    6: "lpr", 7: "news", 8: "uucp", 9: "cron", 10: "authpriv", 11: "ftp",
    12: "ntp", 13: "audit", 14: "alert", 15: "clock", 16: "local0",
    17: "local1", 18: "local2", 19: "local3", 20: "local4", 21: "local5",
    22: "local6", 23: "local7",
}

PRI_RE = re.compile(r"^<(\d{1,3})>")
RFC5424_RE = re.compile(
    r"^(?P<version>\d{1,2})\s+(?P<ts>\S+)\s+(?P<host>\S+)\s+(?P<app>\S+)\s+"
    r"(?P<procid>\S+)\s+(?P<msgid>\S+)\s+(?P<sd>-|\[[^\]]*\])\s*(?P<msg>.*)$"
)
# O nome do aplicativo termina antes do `[` do pid: o pid não contamina o nome.
RFC3164_RE = re.compile(
    r"^(?P<ts>[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+(?P<host>\S+)\s+"
    r"(?P<tag>[^\s:\[]+)(?:\[(?P<pid>\d+)\])?:?\s*(?P<msg>.*)$"
)


def _parse_iso(value: str, fallback: float) -> float:
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00")).timestamp()
    except (ValueError, AttributeError):
        return fallback


def _parse_ctime(value: str, now: float) -> float:
    try:
        year = datetime.fromtimestamp(now).year
        base = datetime.strptime(f"{year} {value}", "%Y %b %d %H:%M:%S")
        ts = base.replace(tzinfo=timezone.utc).timestamp()
        if ts > now + 86400:
            ts -= 365 * 86400
        return ts
    except ValueError:
        return now


def parse_syslog(raw: str | bytes, *, now: float | None = None) -> dict[str, Any]:
    """Interpreta uma linha syslog (RFC5424, RFC3164 ou texto livre)."""
    now = time.time() if now is None else float(now)
    text = raw.decode("utf-8", errors="replace") if isinstance(raw, (bytes, bytearray)) else str(raw)
    text = text.strip("\r\n\x00 ")

    pri = 13 * 8 + 6  # user.info
    match = PRI_RE.match(text)
    if match:
        pri = int(match.group(1))
        text = text[match.end():]

    facility_code = pri >> 3
    sev_sys = pri & 7
    parsed: dict[str, Any] = {
        "pri": pri,
        "facility": FACILITIES.get(facility_code, f"fac{facility_code}"),
        "facility_code": facility_code,
        "severity_syslog": sev_sys,
        "severity_ori": SYSLOG_SEVERITY_MAP.get(sev_sys, 4),
        "ts": now,
        "hostname": None,
        "app": None,
        "procid": None,
        "msgid": None,
        "structured_data": None,
        "message": text,
        "rfc": "unknown",
    }

    m5424 = RFC5424_RE.match(text)
    if m5424:
        parsed["rfc"] = "rfc5424"
        parsed["ts"] = _parse_iso(m5424.group("ts"), now)
        parsed["hostname"] = m5424.group("host") if m5424.group("host") != "-" else None
        parsed["app"] = m5424.group("app") if m5424.group("app") != "-" else None
        parsed["procid"] = m5424.group("procid") if m5424.group("procid") != "-" else None
        parsed["msgid"] = m5424.group("msgid") if m5424.group("msgid") != "-" else None
        sd = m5424.group("sd")
        parsed["structured_data"] = None if sd == "-" else sd
        parsed["message"] = m5424.group("msg") or ""
        return parsed

    m3164 = RFC3164_RE.match(text)
    if m3164:
        parsed["rfc"] = "rfc3164"
        parsed["ts"] = _parse_ctime(m3164.group("ts"), now)
        parsed["hostname"] = m3164.group("host")
        # `tag` já vem sem o sufixo [pid]; o pid fica apenas em `procid`.
        parsed["app"] = m3164.group("tag")
        parsed["procid"] = m3164.group("pid")
        parsed["message"] = m3164.group("msg") or ""
        return parsed

    return parsed


class SyslogCollector(Collector):
    name = "syslog"
    capabilities = ("log_syslog",)

    def __init__(self, ctx: CollectorContext) -> None:
        super().__init__(ctx)
        self._queue: "queuelib.Queue[tuple[bytes, str]]" = queuelib.Queue(maxsize=MAX_QUEUE)
        self._sockets: list[socket.socket] = []
        self._threads: list[threading.Thread] = []
        self._tailer: FileTailer | None = None
        self._started = False
        self._bind = "127.0.0.1"
        self._udp: int | None = None
        self._tcp: int | None = None
        self._path: str | None = None

    def on_configure(self) -> None:
        self._bind = str(self.cfg_get("bind") or "127.0.0.1")
        udp = self.cfg_get("listen_udp")
        tcp = self.cfg_get("listen_tcp")
        self._udp = int(udp) if udp else None
        self._tcp = int(tcp) if tcp else None
        self._path = str(self.cfg_get("path")) if self.cfg_get("path") else None
        if self._path:
            self._tailer = FileTailer(
                self._path,
                self.ctx.state,
                read_from_end=bool(self.cfg_get("read_from_end", True)),
                max_line_bytes=int(self.cfg_get("max_line_bytes", 8192)),
                key=f"syslog:{self._path}",
            )
        if self._udp or self._tcp:
            self._poll_seconds = max(0.1, float(self.cfg_get("poll_seconds", 0.5)))

    # ---------------------------------------------------------------- listeners
    def _push(self, data: bytes, transport: str) -> None:
        try:
            self._queue.put_nowait((data, transport))
        except queuelib.Full:
            self.bump("queue_drops")

    def _udp_loop(self, sock: socket.socket) -> None:
        while not self._stop.is_set():
            try:
                data, _ = sock.recvfrom(65535)
            except socket.timeout:
                continue
            except OSError:
                break
            self._push(data, "udp")

    def _tcp_conn_loop(self, conn: socket.socket) -> None:
        try:
            conn.settimeout(1.0)
            buffer = b""
            while not self._stop.is_set():
                try:
                    chunk = conn.recv(65535)
                except socket.timeout:
                    continue
                except OSError:
                    break
                if not chunk:
                    break
                buffer += chunk
                while b"\n" in buffer:
                    line, buffer = buffer.split(b"\n", 1)
                    if line.strip():
                        self._push(line, "tcp")
            if buffer.strip():
                self._push(buffer, "tcp")
        finally:
            try:
                conn.close()
            except OSError:
                pass

    def _tcp_loop(self, srv: socket.socket) -> None:
        while not self._stop.is_set():
            try:
                conn, _ = srv.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            threading.Thread(
                target=self._tcp_conn_loop, args=(conn,), daemon=True, name="ori-syslog-conn"
            ).start()

    def _ensure_started(self) -> None:
        if self._started:
            return
        try:
            if self._udp:
                sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                sock.bind((self._bind, self._udp))
                sock.settimeout(0.5)
                self._sockets.append(sock)
                thread = threading.Thread(target=self._udp_loop, args=(sock,), daemon=True, name="ori-syslog-udp")
                thread.start()
                self._threads.append(thread)
            if self._tcp:
                srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                srv.bind((self._bind, self._tcp))
                srv.listen(16)
                srv.settimeout(0.5)
                self._sockets.append(srv)
                thread = threading.Thread(target=self._tcp_loop, args=(srv,), daemon=True, name="ori-syslog-tcp")
                thread.start()
                self._threads.append(thread)
            self._started = True
        except OSError as exc:
            self.record_error(f"bind falhou: {exc}")

    # ------------------------------------------------------------- linha → evento
    def feed(self, raw: str | bytes, transport: str = "local") -> dict[str, Any]:
        """Converte uma linha em corpo de evento ORI-ECS (usado em teste e no collect)."""
        parsed = parse_syslog(raw)
        labels: dict[str, Any] = {
            "collector": "syslog",
            "facility": parsed["facility"],
            "rfc": parsed["rfc"],
            "transport": transport,
        }
        if parsed.get("structured_data"):
            labels["structured_data"] = str(parsed["structured_data"])[:200]
        if parsed.get("msgid"):
            labels["msgid"] = parsed["msgid"]
        process: dict[str, Any] = {}
        if parsed.get("app"):
            process["name"] = parsed["app"]
        if parsed.get("procid"):
            try:
                process["pid"] = int(parsed["procid"])
            except (TypeError, ValueError):
                process["pid"] = None
        host = {"name": parsed["hostname"]} if parsed.get("hostname") else {}
        return {
            "category": "log",
            "module": "syslog",
            "action": "log_line",
            "source": "local_syslog",
            "severity": int(parsed["severity_ori"]),
            "ts": float(parsed["ts"]),
            "host": host,
            "process": process,
            "raw": raw_field(parsed["message"]),
            "labels": labels,
        }

    # ----------------------------------------------------------------- coleta
    def collect(self) -> Iterator[dict[str, Any]]:
        if self._udp or self._tcp:
            self._ensure_started()

        drained = 0
        while drained < MAX_DRAIN_PER_POLL:
            try:
                data, transport = self._queue.get_nowait()
            except queuelib.Empty:
                break
            drained += 1
            self.bump("lines")
            yield self.feed(data, transport)

        if self._tailer is not None:
            result = self._tailer.read()
            for line in result.lines:
                self.bump("lines")
                yield self.feed(line, "file")

    def on_stop(self) -> None:
        for sock in self._sockets:
            try:
                sock.close()
            except OSError:
                pass
        self._sockets.clear()
        for thread in self._threads:
            thread.join(timeout=2)
        self._threads.clear()

    def health(self) -> dict[str, Any]:
        base = super().health()
        if base["detail"] == "ok":
            base["detail"] = (
                f"udp={self._udp} tcp={self._tcp} arquivo={bool(self._path)} fila={self._queue.qsize()}"
            )
        base["counters"]["queue_depth"] = self._queue.qsize()
        return base