"""Registro de coletores do ORI AGENT."""

from __future__ import annotations

from typing import Any

from .av import AvCollector
from .base import Collector, CollectorContext, FileTailer, TailResult, decode_proc_net_address, raw_field
from .edr import EdrCollector
from .files import FilesCollector
from .inventory import InventoryCollector
from .journald import JournaldCollector
from .simulated import SimulatedCollector
from .syslog import SyslogCollector, parse_syslog
from .winevent import WindowsEventCollector

REGISTRY: dict[str, type[Collector]] = {
    "files": FilesCollector,
    "syslog": SyslogCollector,
    "winevent": WindowsEventCollector,
    "journald": JournaldCollector,
    "edr": EdrCollector,
    "av": AvCollector,
    "inventory": InventoryCollector,
    "simulated": SimulatedCollector,
}


class UnknownCollectorError(KeyError):
    """Coletor não registrado."""


def create_collector(name: str, ctx: CollectorContext) -> Collector:
    """Instancia o coletor pelo nome da política. Sem carga dinâmica de código."""
    try:
        cls = REGISTRY[str(name)]
    except KeyError as exc:
        raise UnknownCollectorError(f"coletor desconhecido: {name}") from exc
    return cls(ctx)


def available() -> list[str]:
    return sorted(REGISTRY)


def describe() -> dict[str, list[str]]:
    """Nome → capacidades declaradas, sem instanciar."""
    return {name: list(cls.capabilities) for name, cls in REGISTRY.items()}


__all__ = [
    "AvCollector",
    "Collector",
    "CollectorContext",
    "EdrCollector",
    "FileTailer",
    "FilesCollector",
    "InventoryCollector",
    "JournaldCollector",
    "REGISTRY",
    "SimulatedCollector",
    "SyslogCollector",
    "TailResult",
    "UnknownCollectorError",
    "WindowsEventCollector",
    "available",
    "create_collector",
    "decode_proc_net_address",
    "describe",
    "parse_syslog",
    "raw_field",
]