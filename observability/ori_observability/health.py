"""Saúde do próprio SIEM: serviços, conectores e recursos do host (stdlib)."""
from __future__ import annotations

import os
import shutil
import threading
import time
from typing import Any, Callable, Dict, List, Optional, Tuple

from .config import ObservabilityConfig
from .models import HealthComponent, HealthSnapshot, HealthStatus
from .registry import MetricsRegistry

THRESHOLDS: Dict[str, Tuple[float, float]] = {
    "cpu_percent": (85.0, 95.0),
    "memory_percent": (90.0, 97.0),
    "disk_percent": (85.0, 95.0),
}

_CONNECTOR_MAP = {HealthStatus.UP: 1.0, HealthStatus.DEGRADED: 0.5,
                  HealthStatus.DOWN: 0.0, HealthStatus.UNKNOWN: 0.0}


def _read_meminfo() -> Optional[Dict[str, float]]:
    try:
        with open("/proc/meminfo", "r", encoding="utf-8") as handle:
            info: Dict[str, float] = {}
            for line in handle:
                parts = line.split(":", 1)
                if len(parts) != 2:
                    continue
                tokens = parts[1].split()
                if not tokens:
                    continue
                value = float(tokens[0])
                if len(tokens) > 1 and tokens[1].lower() == "kb":
                    value *= 1024.0
                info[parts[0].strip()] = value
        total = info.get("MemTotal")
        available = info.get("MemAvailable", info.get("MemFree"))
        if not total or available is None:
            return None
        return {
            "memory_total_bytes": total,
            "memory_available_bytes": available,
            "memory_percent": round(100.0 * (total - available) / total, 2),
        }
    except (OSError, ValueError):
        return None


class HealthCollector:
    def __init__(self, registry: MetricsRegistry,
                 config: Optional[ObservabilityConfig] = None, clock=time.time) -> None:
        self.registry = registry
        self.config = config or ObservabilityConfig()
        self._clock = clock
        self._lock = threading.RLock()
        self._probes: Dict[str, Tuple[Callable[[], Tuple[str, str]], str]] = {}
        self._connectors: Dict[str, Dict[str, Any]] = {}
        self._resources: Dict[str, Any] = {}
        self._resources_at = 0.0
        self.last_snapshot: Optional[HealthSnapshot] = None

    # ---------------------------------------------------------------- registro
    def register_probe(self, name: str, probe: Callable[[], Tuple[str, str]],
                       kind: str = "service") -> None:
        with self._lock:
            self._probes[name] = (probe, kind)

    def set_connector(self, source: str, status: str, detail: str = "",
                      last_event_at: Optional[float] = None,
                      eps: Optional[float] = None) -> HealthComponent:
        with self._lock:
            self._connectors[source] = {
                "status": status, "detail": detail, "last_event_at": last_event_at,
                "eps": eps, "checked_at": self._clock(),
            }
        self.registry.gauge("ori_connector_up", _CONNECTOR_MAP.get(status, 0.0),
                            {"source": source}, "Estado do conector (1 up, 0.5 degradado, 0 down).")
        return self._connector_component(source, self._connectors[source])

    def _connector_component(self, source: str, data: Dict[str, Any]) -> HealthComponent:
        return HealthComponent(
            name=f"connector:{source}", kind="connector", status=data["status"],
            detail=data.get("detail", ""), checked_at=data.get("checked_at", self._clock()),
            metrics={"eps": data.get("eps"), "last_event_at": data.get("last_event_at")},
        )

    # ---------------------------------------------------------------- recursos
    def sample_resources(self, force: bool = False,
                         now: Optional[float] = None) -> Dict[str, Any]:
        now = self._clock() if now is None else now
        with self._lock:
            if not force and self._resources and (now - self._resources_at) < 5.0:
                return dict(self._resources)
        values: Dict[str, Any] = {}
        try:
            load = os.getloadavg()
            cpus = os.cpu_count() or 1
            values["load1"] = round(load[0], 3)
            values["cpu_percent"] = round(min(100.0, (load[0] / cpus) * 100.0), 2)
        except (OSError, AttributeError):
            pass
        memory = _read_meminfo()
        if memory:
            values.update(memory)
        try:
            usage = shutil.disk_usage(self.config.disk_path)
            values["disk_total_bytes"] = usage.total
            values["disk_used_bytes"] = usage.used
            values["disk_free_bytes"] = usage.free
            values["disk_percent"] = round(100.0 * usage.used / usage.total, 2) if usage.total else 0.0
        except OSError:
            pass
        for metric in ("cpu_percent", "memory_percent", "disk_percent"):
            if metric in values:
                self.registry.gauge("ori_host_" + metric, float(values[metric]),
                                    help_text="Uso do recurso do host em percentual.")
        with self._lock:
            self._resources = dict(values)
            self._resources_at = now
        return dict(values)

    def _resource_components(self, resources: Dict[str, Any], now: float) -> List[HealthComponent]:
        components: List[HealthComponent] = []
        for metric in ("cpu_percent", "memory_percent", "disk_percent"):
            if metric not in resources:
                continue
            value = float(resources[metric])
            warn, crit = THRESHOLDS[metric]
            status = (HealthStatus.DOWN if value >= crit else
                      HealthStatus.DEGRADED if value >= warn else HealthStatus.UP)
            components.append(HealthComponent(
                name=f"resource:{metric}", kind="resource", status=status,
                detail=f"{value}% (limiar {warn}% / {crit}%)", checked_at=now,
                metrics={"value": value},
            ))
        return components

    # ---------------------------------------------------------------- snapshot
    def snapshot(self, now: Optional[float] = None) -> HealthSnapshot:
        now = self._clock() if now is None else now
        components: List[HealthComponent] = []
        with self._lock:
            probes = list(self._probes.items())
            connectors = dict(self._connectors)
        for name, (probe, kind) in probes:
            try:
                status, detail = probe()
            except Exception as exc:  # sonda nunca derruba o snapshot
                status, detail = HealthStatus.UNKNOWN, f"{type(exc).__name__}: {exc}"
            components.append(HealthComponent(name=name, kind=kind, status=status,
                                              detail=detail, checked_at=now))
        for source, data in connectors.items():
            components.append(self._connector_component(source, data))
        components.extend(self._resource_components(self.sample_resources(now=now), now))
        overall = HealthStatus.worst([c.status for c in components]) if components else HealthStatus.UNKNOWN
        snapshot = HealthSnapshot(status=overall, components=components, generated_at=now)
        with self._lock:
            self.last_snapshot = snapshot
        self.registry.inc("ori_platform_health_checks_total", 1.0, {"result": overall},
                          "Verificações de saúde da plataforma por resultado.")
        for component in components:
            self.registry.gauge("ori_platform_health", _CONNECTOR_MAP.get(component.status, 0.0),
                                {"component": component.name, "kind": component.kind},
                                "Estado do componente (1 up, 0.5 degradado, 0 down).")
        return snapshot