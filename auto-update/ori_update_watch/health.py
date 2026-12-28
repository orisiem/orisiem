"""Saude e sobrecarga: CPU, memoria, disco, filas, latencia, EPS, quarentena."""

from __future__ import annotations

import json
import os
import shutil
from dataclasses import dataclass, field
from pathlib import Path

from .models import Finding, KIND_FALHA, KIND_OVERLOAD


@dataclass
class HealthSnapshot:
    cpu_percent: float = 0.0
    mem_percent: float = 0.0
    disk_percent: float = 0.0
    ingest_queue: int = 0
    pipeline_latency_ms: float = 0.0
    eps: float = 0.0
    quarantine_events: int = 0
    services_total: int = 0
    services_inactive: list[str] = field(default_factory=list)
    runtime_available: bool = True
    collected_at: str = ""


def _severity(value: float, threshold: float) -> str:
    if threshold <= 0:
        return "high"
    return "critical" if value >= threshold * 1.15 else "high"


def evaluate_health(snapshot: HealthSnapshot, thresholds) -> list[Finding]:
    findings: list[Finding] = []

    if snapshot.cpu_percent >= thresholds.cpu_percent:
        findings.append(
            Finding(
                id="HLT-CPU",
                kind=KIND_OVERLOAD,
                severity=_severity(snapshot.cpu_percent, thresholds.cpu_percent),
                component="host",
                description=(
                    f"CPU em {snapshot.cpu_percent:.1f}% (limiar {thresholds.cpu_percent:.0f}%)"
                ),
                fix_available=True,
                recommended_action="Reduzir concorrencia de ingestao e revisar processos ativos",
                source="health",
            )
        )

    if snapshot.mem_percent >= thresholds.mem_percent:
        findings.append(
            Finding(
                id="HLT-MEM",
                kind=KIND_OVERLOAD,
                severity=_severity(snapshot.mem_percent, thresholds.mem_percent),
                component="host",
                description=(
                    f"Memoria em {snapshot.mem_percent:.1f}% (limiar {thresholds.mem_percent:.0f}%)"
                ),
                fix_available=True,
                recommended_action="Revisar retencao em memoria e limites dos workers",
                source="health",
            )
        )

    if snapshot.disk_percent >= thresholds.disk_percent:
        findings.append(
            Finding(
                id="HLT-DISK",
                kind=KIND_OVERLOAD,
                severity=_severity(snapshot.disk_percent, thresholds.disk_percent),
                component="host",
                description=(
                    f"Disco em {snapshot.disk_percent:.1f}% (limiar {thresholds.disk_percent:.0f}%)"
                ),
                fix_available=True,
                recommended_action="Aplicar politica de retencao e expandir armazenamento",
                source="health",
            )
        )

    if snapshot.ingest_queue >= thresholds.ingest_queue:
        findings.append(
            Finding(
                id="HLT-QUEUE",
                kind=KIND_OVERLOAD,
                severity=_severity(snapshot.ingest_queue, thresholds.ingest_queue),
                component="ingest",
                description=(
                    f"Fila de ingestao em {snapshot.ingest_queue} itens "
                    f"(limiar {thresholds.ingest_queue})"
                ),
                fix_available=True,
                recommended_action="Escalar workers de ingestao e verificar backpressure",
                source="health",
            )
        )

    if snapshot.pipeline_latency_ms >= thresholds.pipeline_latency_ms:
        findings.append(
            Finding(
                id="HLT-LATENCY",
                kind=KIND_OVERLOAD,
                severity=_severity(
                    snapshot.pipeline_latency_ms, thresholds.pipeline_latency_ms
                ),
                component="correlator",
                description=(
                    f"Latencia do pipeline em {snapshot.pipeline_latency_ms:.1f} ms "
                    f"(limiar {thresholds.pipeline_latency_ms:.0f} ms)"
                ),
                fix_available=True,
                recommended_action="Revisar regras de correlacao e indices de busca",
                source="health",
            )
        )

    if snapshot.runtime_available and snapshot.eps < thresholds.eps_min:
        findings.append(
            Finding(
                id="HLT-EPS",
                kind=KIND_OVERLOAD,
                severity="high",
                component="ingest",
                description=(
                    f"Taxa de eventos em {snapshot.eps:.1f} EPS "
                    f"(minimo esperado {thresholds.eps_min:.0f} EPS)"
                ),
                fix_available=True,
                recommended_action="Verificar conectores de coleta e possivel pipeline parado",
                source="health",
            )
        )

    if snapshot.quarantine_events >= thresholds.quarantine_events:
        findings.append(
            Finding(
                id="HLT-QUARANTINE",
                kind=KIND_OVERLOAD,
                severity=_severity(snapshot.quarantine_events, thresholds.quarantine_events),
                component="quarantine",
                description=(
                    f"{snapshot.quarantine_events} eventos em quarentena "
                    f"(limiar {thresholds.quarantine_events})"
                ),
                fix_available=True,
                recommended_action="Reprocessar quarentena e ajustar parsers com falha",
                source="health",
            )
        )

    for service in snapshot.services_inactive:
        findings.append(
            Finding(
                id=f"HLT-SVC-{service}",
                kind=KIND_FALHA,
                severity="high",
                component="systemd",
                description=f"Servico do ORI inativo: {service}",
                fix_available=True,
                recommended_action=f"Reiniciar {service} e verificar o journal do servico",
                source="health",
            )
        )

    return findings


class LinuxHealthProbes:
    """Coletor real (somente leitura)."""

    def __init__(self, transport, root: str | Path, runtime_state_path=None, disk_path="/"):
        self.transport = transport
        self.root = Path(root)
        self.runtime_state_path = Path(runtime_state_path) if runtime_state_path else None
        self.disk_path = disk_path

    @staticmethod
    def _cpu_percent() -> float:
        try:
            load1 = os.getloadavg()[0]
            cores = os.cpu_count() or 1
            return min(100.0, (load1 / cores) * 100.0)
        except OSError:
            return 0.0

    @staticmethod
    def _mem_percent() -> float:
        try:
            info = {}
            with open("/proc/meminfo", "r", encoding="utf-8") as fh:
                for line in fh:
                    key, _, rest = line.partition(":")
                    info[key.strip()] = rest.strip().split()[0]
            total = float(info.get("MemTotal", 0))
            available = float(info.get("MemAvailable", 0))
            if total <= 0:
                return 0.0
            return max(0.0, min(100.0, (1.0 - available / total) * 100.0))
        except (OSError, ValueError):
            return 0.0

    def _disk_percent(self) -> float:
        try:
            usage = shutil.disk_usage(self.disk_path)
            if usage.total <= 0:
                return 0.0
            return (usage.used / usage.total) * 100.0
        except OSError:
            return 0.0

    def _runtime(self) -> dict:
        if not self.runtime_state_path or not self.runtime_state_path.exists():
            return {}
        try:
            return json.loads(self.runtime_state_path.read_text(encoding="utf-8"))
        except (ValueError, OSError):
            return {}

    def _services(self) -> tuple[int, list[str]]:
        out = self.transport.run(
            ["systemctl", "list-units", "--type=service", "--all", "--no-legend"]
        ).stdout
        total = 0
        inactive: list[str] = []
        for line in (out or "").splitlines():
            parts = line.split()
            if len(parts) < 4:
                continue
            unit, _load, active, _sub = parts[0], parts[1], parts[2], parts[3]
            if not unit.startswith("ori-"):
                continue
            total += 1
            if active != "active":
                inactive.append(unit)
        return total, inactive

    def collect(self) -> HealthSnapshot:
        runtime = self._runtime()
        total, inactive = self._services()
        return HealthSnapshot(
            cpu_percent=self._cpu_percent(),
            mem_percent=self._mem_percent(),
            disk_percent=self._disk_percent(),
            ingest_queue=int(runtime.get("ingest_queue", 0)),
            pipeline_latency_ms=float(runtime.get("pipeline_latency_ms", 0.0)),
            eps=float(runtime.get("eps", 0.0)),
            quarantine_events=int(runtime.get("quarantine_events", 0)),
            services_total=total,
            services_inactive=inactive,
            runtime_available=bool(runtime),
        )