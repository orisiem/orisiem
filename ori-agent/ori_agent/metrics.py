"""Métricas internas do agente: contadores, medidores e provedores sob demanda."""

from __future__ import annotations

import os
import threading
import time
from typing import Any, Callable


def _key(name: str, labels: dict[str, Any]) -> str:
    if not labels:
        return name
    parts = ",".join(f"{k}={labels[k]}" for k in sorted(labels))
    return f"{name}{{{parts}}}"


class Metrics:
    """Registro thread-safe de métricas do próprio agente."""

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._values: dict[str, float] = {}
        self._providers: dict[str, Callable[[], Any]] = {}
        self.start_ts = time.time()

    def inc(self, name: str, value: float = 1, **labels: Any) -> None:
        with self._lock:
            key = _key(name, labels)
            self._values[key] = self._values.get(key, 0) + value

    def set(self, name: str, value: float, **labels: Any) -> None:
        with self._lock:
            self._values[_key(name, labels)] = value

    def get(self, name: str, **labels: Any) -> float:
        with self._lock:
            return self._values.get(_key(name, labels), 0)

    def register_provider(self, name: str, fn: Callable[[], Any]) -> None:
        with self._lock:
            self._providers[name] = fn

    def snapshot(self) -> dict[str, Any]:
        with self._lock:
            data: dict[str, Any] = dict(self._values)
            providers = dict(self._providers)
        data["agent_uptime_seconds"] = round(time.time() - self.start_ts, 3)
        for name, fn in providers.items():
            try:
                data[name] = fn()
            except Exception as exc:  # provedor não pode derrubar o snapshot
                data[name] = f"error:{type(exc).__name__}"
        return data


def process_cpu_percent() -> float:
    """CPU acumulada do processo (aproximada por tempos de CPU / uptime)."""
    times = os.times()
    cpu = times.user + times.system
    return round(cpu, 3)


def process_rss_bytes() -> int:
    try:
        with open("/proc/self/statm", "r", encoding="ascii") as fh:
            fields = fh.read().split()
        page = os.sysconf("SC_PAGE_SIZE")
        return int(fields[1]) * page
    except (OSError, ValueError, IndexError):
        return 0


def register_default_providers(metrics: Metrics, data_dir: str) -> None:
    metrics.register_provider("cpu_seconds_total", process_cpu_percent)
    metrics.register_provider("rss_bytes", process_rss_bytes)

    def disk_free() -> int:
        try:
            import shutil

            return shutil.disk_usage(data_dir).free
        except OSError:
            return 0

    metrics.register_provider("disk_free_bytes", disk_free)