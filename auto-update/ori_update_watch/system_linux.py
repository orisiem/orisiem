"""Inspecao do sistema operacional Linux (apt, kernel, reboot)."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable

APT_LIST_RE = re.compile(
    r"^(?P<name>[^/\s]+)/(?P<suite>\S+)\s+(?P<candidate>\S+)\s+(?P<arch>\S+)\s+"
    r"\[upgradable from:\s*(?P<current>[^\]]+)\]"
)
SIM_RE = re.compile(
    r"^Inst\s+(?P<name>\S+)\s+\[(?P<current>[^\]]+)\]\s+"
    r"\((?P<candidate>\S+)\s+(?P<origin>[^\[]+)\["
)

KERNEL_PREFIXES = ("linux-image", "linux-generic", "linux-modules", "linux-virtual")


@dataclass
class AptPackage:
    name: str
    current: str
    candidate: str
    suite: str = ""
    arch: str = ""

    @property
    def is_security(self) -> bool:
        return "security" in (self.suite or "").lower()

    @property
    def is_kernel(self) -> bool:
        return self.name.startswith(KERNEL_PREFIXES)


@dataclass
class SystemState:
    packages: list[AptPackage] = field(default_factory=list)
    kernel_pending: bool = False
    reboot_required: bool = False
    reboot_reason: str = ""

    @property
    def security_packages(self) -> list[AptPackage]:
        return [p for p in self.packages if p.is_security]

    @property
    def regular_packages(self) -> list[AptPackage]:
        return [p for p in self.packages if not p.is_security]

    @property
    def kernel_packages(self) -> list[AptPackage]:
        return [p for p in self.packages if p.is_kernel]


def parse_apt_list(text: str) -> list[AptPackage]:
    packages: dict[str, AptPackage] = {}
    for line in (text or "").splitlines():
        m = APT_LIST_RE.match(line.strip())
        if not m:
            continue
        pkg = AptPackage(
            name=m.group("name"),
            current=m.group("current").strip(),
            candidate=m.group("candidate"),
            suite=m.group("suite"),
            arch=m.group("arch"),
        )
        packages[pkg.name] = pkg
    return list(packages.values())


def parse_simulation(text: str) -> dict[str, AptPackage]:
    """Extrai origem/suite dos pacotes a partir de `apt-get --simulate upgrade`."""
    result: dict[str, AptPackage] = {}
    for line in (text or "").splitlines():
        m = SIM_RE.match(line.strip())
        if not m:
            continue
        origin = (m.group("origin") or "").strip()
        suite = origin.split()[-1] if origin else ""
        result[m.group("name")] = AptPackage(
            name=m.group("name"),
            current=m.group("current").strip(),
            candidate=m.group("candidate"),
            suite=suite,
        )
    return result


class SystemInspector:
    """Verificacao somente leitura do sistema operacional."""

    def __init__(
        self,
        transport,
        reboot_probe: Callable[[], bool] | None = None,
    ) -> None:
        self.transport = transport
        self.reboot_probe = reboot_probe or self._default_reboot_probe

    @staticmethod
    def _default_reboot_probe() -> bool:
        return Path("/var/run/reboot-required").exists()

    def inspect(self) -> SystemState:
        listed = self.transport.run(["apt", "list", "--upgradable"]).stdout
        packages: dict[str, AptPackage] = {p.name: p for p in parse_apt_list(listed)}

        simulated = self.transport.run(["apt-get", "--simulate", "upgrade"]).stdout
        for name, pkg in parse_simulation(simulated).items():
            if name in packages:
                if pkg.suite:
                    packages[name].suite = pkg.suite
            else:
                packages[name] = pkg

        pkgs = sorted(packages.values(), key=lambda p: p.name)
        kernel_pending = any(p.is_kernel for p in pkgs)
        reboot = bool(self.reboot_probe())

        reason = ""
        if kernel_pending:
            reboot = True
            reason = "kernel novo pendente"
        elif reboot:
            reason = "marcador de reinicio do sistema operacional presente"

        return SystemState(
            packages=pkgs,
            kernel_pending=kernel_pending,
            reboot_required=reboot,
            reboot_reason=reason,
        )