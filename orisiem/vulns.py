"""Repositorio de vulnerabilidades e priorizacao por risco de exposicao.

Combina CISA KEV (exploracao observada), FIRST EPSS (probabilidade) e
NVD (CVSS) por CVE, e ordena por :func:`orisiem.risk.exposure_score`.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Iterable

from .feeds import EpssEntry, KevEntry, NvdEntry
from .risk import exposure_score


@dataclass(frozen=True, slots=True)
class Vulnerability:
    """Visao consolidada de um CVE (KEV + EPSS + NVD)."""

    cve: str
    cvss: float | None = None
    severity: str = ""
    description: str = ""
    epss: float | None = None
    kev: bool = False
    ransomware: bool = False
    published: str = ""


class VulnStore:
    """Guarda KEV, EPSS e NVD por CVE e prioriza por exposicao."""

    def __init__(self) -> None:
        self._kev: dict[str, KevEntry] = {}
        self._epss: dict[str, EpssEntry] = {}
        self._nvd: dict[str, NvdEntry] = {}

    def add_kev(self, entries: Iterable[KevEntry]) -> None:
        """Indexa entradas KEV pelo CVE (chave em maiuscula)."""
        for entry in entries:
            self._kev[entry.cve.upper()] = entry

    def add_epss(self, entries: Iterable[EpssEntry]) -> None:
        """Indexa scores EPSS pelo CVE."""
        for entry in entries:
            self._epss[entry.cve.upper()] = entry

    def add_nvd(self, entries: Iterable[NvdEntry]) -> None:
        """Indexa registros NVD pelo CVE."""
        for entry in entries:
            self._nvd[entry.cve.upper()] = entry

    def get(self, cve: str) -> Vulnerability | None:
        """Devolve a visao consolidada do CVE, ou None se nao conhecido."""
        key = str(cve).upper()
        kev = self._kev.get(key)
        epss = self._epss.get(key)
        nvd = self._nvd.get(key)
        if not (kev or epss or nvd):
            return None
        return Vulnerability(
            cve=key,
            cvss=nvd.cvss if nvd else None,
            severity=nvd.severity if nvd else "",
            description=(nvd.description if nvd else "") or (kev.description if kev else ""),
            epss=epss.score if epss else None,
            kev=bool(kev),
            ransomware=bool(kev.ransomware) if kev else False,
            published=nvd.published if nvd else "",
        )

    def prioritize(self, asset_criticality: float = 60.0, exposure: float = 60.0,
                   limit: int = 20) -> list[tuple[Vulnerability, int]]:
        """Lista (vulnerabilidade, score) do maior para o menor score de exposicao."""
        scored: list[tuple[Vulnerability, int]] = []
        for cve in set(self._kev) | set(self._epss) | set(self._nvd):
            vuln = self.get(cve)
            if vuln is None:
                continue
            score = exposure_score(asset_criticality, exposure, vuln.cvss,
                                   vuln.kev, vuln.epss)
            scored.append((vuln, score))
        scored.sort(key=lambda item: (-item[1], item[0].cve))
        return scored[:max(0, int(limit))]

    def __len__(self) -> int:
        return len(set(self._kev) | set(self._epss) | set(self._nvd))
