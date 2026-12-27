"""Modelo normalizado de vulnerabilidade — ORI SIEM (código original).

Um único registro (:class:`VulnerabilityRecord`) recebe dados de fontes
heterogêneas (NVD, CISA KEV, EPSS, OSV, GitHub Advisory) já traduzidos
pelos conectores em ``connectors.py``. Aqui ficam só validação leve,
fusão (merge) de duplicatas e serialização — nenhuma rede, nenhuma chave.

Licença proposta Apache-2.0. Somente biblioteca padrão.
"""
from __future__ import annotations

import math
import re
from dataclasses import dataclass, field
from datetime import date, datetime, timezone
from typing import Any, Iterable

# Limites anti-DoS (mesmo espírito do módulo CTI do MVP).
MAX_INPUT_BYTES = 10 * 1024 * 1024      # 10 MiB por payload
MAX_RECORDS = 100_000                   # teto por ingestão
MAX_TEXT_LEN = 8_192                    # título/descrição truncados
MAX_LIST_ITEMS = 200                    # aliases/CWEs/referências/afetações
MAX_ERRORS_KEPT = 100

CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,}$", re.IGNORECASE)
GHSA_RE = re.compile(r"^GHSA-[0-9a-z]{4}-[0-9a-z]{4}-[0-9a-z]{4}$", re.IGNORECASE)
CWE_RE = re.compile(r"CWE-\d+", re.IGNORECASE)
# IDs genéricos de outros bancos (PYSEC-2026-1, GO-2026-0001, RUSTSEC-...).
GENERIC_ID_RE = re.compile(r"^[A-Za-z][A-Za-z0-9]*-\d{4}-[A-Za-z0-9][A-Za-z0-9-]*$")

SEVERITY_LABELS = ("none", "low", "medium", "high", "critical")
_SEVERITY_ALIASES = {"moderate": "medium", "med": "medium", "crit": "critical",
                     "informational": "none", "info": "none"}


class VulnFeedError(ValueError):
    """Erro de validação/ingestão de feed de vulnerabilidades."""


def is_cve_id(value: Any) -> bool:
    """True se o valor tem forma de ID CVE."""
    return isinstance(value, str) and bool(CVE_RE.match(value.strip()))


def is_ghsa_id(value: Any) -> bool:
    """True se o valor tem forma de ID GHSA."""
    return isinstance(value, str) and bool(GHSA_RE.match(value.strip()))


def normalize_id(value: Any) -> str:
    """Valida e normaliza um ID de vulnerabilidade (CVE/GHSA/genérico)."""
    text = str(value or "").strip()
    if not text or len(text) > 128:
        raise VulnFeedError(f"id de vulnerabilidade ausente/longo: {value!r}")
    if CVE_RE.match(text) or GHSA_RE.match(text):
        return text.upper() if text.upper().startswith("CVE-") else \
            "GHSA-" + text[5:].lower()
    if GENERIC_ID_RE.match(text):
        return text.upper()
    raise VulnFeedError(f"id de vulnerabilidade inválido: {value!r}")


def normalize_severity(value: Any) -> str | None:
    """Rótulo de severidade canônico, ou None se desconhecido/ausente."""
    if value in (None, ""):
        return None
    text = str(value).strip().lower()
    text = _SEVERITY_ALIASES.get(text, text)
    return text if text in SEVERITY_LABELS else None


def severity_from_cvss(score: float | None) -> str | None:
    """Faixas oficiais CVSS v3: 0 none, <4 low, <7 medium, <9 high, ≥9 critical."""
    if score is None:
        return None
    if score <= 0:
        return "none"
    if score < 4:
        return "low"
    if score < 7:
        return "medium"
    if score < 9:
        return "high"
    return "critical"


def clean_text(value: Any, limit: int = MAX_TEXT_LEN) -> str:
    """Texto aparado e truncado no limite; ausente vira vazio."""
    if value in (None, ""):
        return ""
    return str(value).strip()[:limit]


def parse_datetime(value: Any) -> datetime | None:
    """Data ISO/comum/datetime para datetime UTC; inválida é erro."""
    if value in (None, ""):
        return None
    if isinstance(value, datetime):
        return value if value.tzinfo else value.replace(tzinfo=timezone.utc)
    if isinstance(value, date):
        return datetime(value.year, value.month, value.day, tzinfo=timezone.utc)
    text = str(value).strip()
    try:
        parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%d"):
            try:
                parsed = datetime.strptime(text, fmt)
                break
            except ValueError:
                continue
        else:
            raise VulnFeedError(f"data inválida: {value!r}")
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)


def parse_score(value: Any, *, low: float, high: float, name: str) -> float | None:
    """Número (ou string numérica) dentro de [low, high]; fora disso, erro."""
    if value in (None, ""):
        return None
    if isinstance(value, bool):
        raise VulnFeedError(f"{name} inválido: {value!r}")
    try:
        num = float(value)
    except (TypeError, ValueError) as exc:
        raise VulnFeedError(f"{name} inválido: {value!r}") from exc
    if math.isnan(num) or math.isinf(num) or not (low <= num <= high):
        raise VulnFeedError(f"{name} fora de {low}–{high}: {value!r}")
    return num


def _as_list(value: Any) -> list:
    """String é UM item (nunca iterar caractere a caractere)."""
    if value in (None, ""):
        return []
    if isinstance(value, str):
        return [value]
    if isinstance(value, Iterable):
        return list(value)
    return [value]


def _union(existing: list, incoming: Iterable, limit: int = MAX_LIST_ITEMS) -> list:
    """Acrescenta itens novos à lista, sem duplicar e com teto."""
    for item in incoming:
        if item not in (None, "") and item not in existing and len(existing) < limit:
            existing.append(item)
    return existing


@dataclass
class AffectedPackage:
    """Produto/pacote afetado, com faixas vulneráveis e versões corrigidas."""
    ecosystem: str = ""
    name: str = ""
    purl: str | None = None
    vulnerable_ranges: list[str] = field(default_factory=list)
    fixed_versions: list[str] = field(default_factory=list)
    versions: list[str] = field(default_factory=list)   # versões listadas (OSV)

    def __post_init__(self) -> None:
        """Normaliza ecossistema, nome, purl e listas de versões."""
        self.ecosystem = clean_text(self.ecosystem, 64).lower()
        self.name = clean_text(self.name, 256)
        self.purl = clean_text(self.purl, 512) or None
        for attr in ("vulnerable_ranges", "fixed_versions", "versions"):
            setattr(self, attr, _union([], [clean_text(v, 512)
                                            for v in _as_list(getattr(self, attr))]))

    @property
    def key(self) -> tuple[str, str]:
        """Chave de fusão do pacote: (ecossistema, nome minúsculo)."""
        return (self.ecosystem, self.name.lower())

    def merge(self, other: "AffectedPackage") -> None:
        """Funde faixas/versões de outro pacote igual, sem duplicar."""
        self.purl = self.purl or other.purl
        _union(self.vulnerable_ranges, other.vulnerable_ranges)
        _union(self.fixed_versions, other.fixed_versions)
        _union(self.versions, other.versions)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "AffectedPackage":
        """Reconstrói pacote de ``to_dict()`` (export/import)."""
        if not isinstance(data, dict):
            raise VulnFeedError("pacote afetado deve ser objeto")
        return cls(ecosystem=data.get("ecosystem") or "",
                   name=data.get("name") or "", purl=data.get("purl"),
                   vulnerable_ranges=_as_list(data.get("vulnerable_ranges")),
                   fixed_versions=_as_list(data.get("fixed_versions")),
                   versions=_as_list(data.get("versions")))

    def to_dict(self) -> dict[str, Any]:
        """Serializa o pacote afetado em dict pronto para JSON."""
        return {"ecosystem": self.ecosystem, "name": self.name, "purl": self.purl,
                "vulnerable_ranges": list(self.vulnerable_ranges),
                "fixed_versions": list(self.fixed_versions),
                "versions": list(self.versions)}


@dataclass
class VulnerabilityRecord:
    """Vulnerabilidade normalizada, fundível entre fontes.

    ``id`` é o ID da fonte que criou o registro; ``canonical_id``
    prefere o CVE quando conhecido. ``kev``/``epss``/``cvss_score``
    ausentes significam "fonte não informou" — nunca inventados.
    """
    id: str
    cve_id: str | None = None
    aliases: list[str] = field(default_factory=list)
    title: str = ""
    description: str = ""
    published: datetime | None = None
    modified: datetime | None = None
    cvss_score: float | None = None
    cvss_vector: str | None = None
    cvss_severity: str | None = None
    epss_score: float | None = None          # probabilidade 0–1 (FIRST EPSS)
    epss_percentile: float | None = None     # percentil 0–1
    epss_date: datetime | None = None
    kev: bool = False                        # consta no CISA KEV
    kev_date_added: datetime | None = None
    kev_due_date: datetime | None = None
    kev_ransomware: bool | None = None       # None = desconhecido
    cwe_ids: list[str] = field(default_factory=list)
    affected: list[AffectedPackage] = field(default_factory=list)
    references: list[str] = field(default_factory=list)
    sources: list[str] = field(default_factory=list)
    vendor: str | None = None
    product: str | None = None
    status: str | None = None                # ex.: rejected/withdrawn/analyzed

    def __post_init__(self) -> None:
        """Valida/normaliza IDs, datas, scores, CWEs e listas."""
        self.id = normalize_id(self.id)
        if self.cve_id:
            if not is_cve_id(self.cve_id):
                raise VulnFeedError(f"cve_id inválido: {self.cve_id!r}")
            self.cve_id = self.cve_id.strip().upper()
        elif is_cve_id(self.id):
            self.cve_id = self.id
        aliases: list[str] = []
        for alias in _as_list(self.aliases):
            try:
                normalized = normalize_id(alias)
            except VulnFeedError:
                continue  # alias estranho de uma fonte não derruba o registro
            if normalized != self.id and normalized not in aliases:
                aliases.append(normalized)
            if self.cve_id is None and is_cve_id(normalized):
                self.cve_id = normalized
        self.aliases = aliases[:MAX_LIST_ITEMS]
        self.title = clean_text(self.title, 512)
        self.description = clean_text(self.description)
        self.published = parse_datetime(self.published)
        self.modified = parse_datetime(self.modified)
        self.cvss_score = parse_score(self.cvss_score, low=0, high=10, name="cvss")
        self.cvss_vector = clean_text(self.cvss_vector, 256) or None
        self.cvss_severity = normalize_severity(self.cvss_severity) or \
            severity_from_cvss(self.cvss_score)
        self.epss_score = parse_score(self.epss_score, low=0, high=1, name="epss")
        self.epss_percentile = parse_score(self.epss_percentile, low=0, high=1,
                                           name="epss_percentile")
        self.epss_date = parse_datetime(self.epss_date)
        self.kev_date_added = parse_datetime(self.kev_date_added)
        self.kev_due_date = parse_datetime(self.kev_due_date)
        cwes = []
        for cwe in _as_list(self.cwe_ids):
            for hit in CWE_RE.findall(str(cwe)):
                if hit.upper() not in cwes:
                    cwes.append(hit.upper())
        self.cwe_ids = cwes[:MAX_LIST_ITEMS]
        self.references = _union([], [clean_text(r, 2_048)
                                      for r in _as_list(self.references)])
        self.sources = _union([], [clean_text(s, 64).lower()
                                   for s in _as_list(self.sources)])
        self.affected = [pkg if isinstance(pkg, AffectedPackage)
                         else AffectedPackage.from_dict(pkg)
                         for pkg in _as_list(self.affected)
                         if isinstance(pkg, (AffectedPackage, dict))][:MAX_LIST_ITEMS]
        self.vendor = clean_text(self.vendor, 256) or None
        self.product = clean_text(self.product, 256) or None
        self.status = clean_text(self.status, 64).lower() or None

    @property
    def canonical_id(self) -> str:
        """ID canônico do registro: CVE quando conhecido, senão o id."""
        return self.cve_id or self.id

    @property
    def all_ids(self) -> list[str]:
        """Todos os IDs conhecidos (id, CVE e aliases), sem duplicar."""
        ids = [self.id]
        for alias in [self.cve_id, *self.aliases]:
            if alias and alias not in ids:
                ids.append(alias)
        return ids

    def merge(self, other: "VulnerabilityRecord") -> None:
        """Funde o mesmo CVE vindo de outra fonte (conservador, sem inventar).

        CVSS conflitante: fica o maior (com vetor/severidade dele).
        EPSS: fica o mais recente; sem data comparável, o maior.
        KEV é "pegajoso" (OR); revogação/rejeição também.
        """
        if self.cve_id is None:
            self.cve_id = other.cve_id
        _union(self.aliases, [i for i in other.all_ids if i != self.id])
        if not self.title:
            self.title = other.title
        if len(other.description) > len(self.description):
            self.description = other.description
        published = [d for d in (self.published, other.published) if d]
        self.published = min(published) if published else None
        modified = [d for d in (self.modified, other.modified) if d]
        self.modified = max(modified) if modified else None
        if other.cvss_score is not None and \
                (self.cvss_score is None or other.cvss_score > self.cvss_score):
            self.cvss_score = other.cvss_score
            self.cvss_vector = other.cvss_vector or self.cvss_vector
            self.cvss_severity = other.cvss_severity or self.cvss_severity
        else:
            self.cvss_vector = self.cvss_vector or other.cvss_vector
            self.cvss_severity = self.cvss_severity or other.cvss_severity
        if other.epss_score is not None:
            newer = other.epss_date and (self.epss_date is None or
                                         other.epss_date >= self.epss_date)
            if self.epss_score is None or newer or other.epss_score > self.epss_score:
                self.epss_score = other.epss_score
                self.epss_percentile = other.epss_percentile \
                    if other.epss_percentile is not None else self.epss_percentile
                self.epss_date = other.epss_date or self.epss_date
        self.kev = self.kev or other.kev
        added = [d for d in (self.kev_date_added, other.kev_date_added) if d]
        self.kev_date_added = min(added) if added else None
        due = [d for d in (self.kev_due_date, other.kev_due_date) if d]
        self.kev_due_date = min(due) if due else None
        if other.kev_ransomware is True or self.kev_ransomware is None:
            self.kev_ransomware = other.kev_ransomware \
                if other.kev_ransomware is not None else self.kev_ransomware
        _union(self.cwe_ids, other.cwe_ids)
        by_key = {pkg.key: pkg for pkg in self.affected}
        for pkg in other.affected:
            if pkg.key in by_key:
                by_key[pkg.key].merge(pkg)
            elif len(self.affected) < MAX_LIST_ITEMS:
                self.affected.append(pkg)
                by_key[pkg.key] = pkg
        _union(self.references, other.references)
        _union(self.sources, other.sources)
        self.vendor = self.vendor or other.vendor
        self.product = self.product or other.product
        if other.status in ("rejected", "withdrawn") or self.status is None:
            self.status = other.status if other.status else self.status

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "VulnerabilityRecord":
        """Reconstrói de ``to_dict()`` preservando fontes/aliases/KEV/
        EPSS/CVSS (round-trip de export/import sem perder proveniência)."""
        if not isinstance(data, dict):
            raise VulnFeedError("registro de vulnerabilidade deve ser objeto")
        return cls(
            id=data.get("source_id") or data.get("id"),
            cve_id=data.get("cve_id"), aliases=_as_list(data.get("aliases")),
            title=data.get("title") or "",
            description=data.get("description") or "",
            published=data.get("published"), modified=data.get("modified"),
            cvss_score=data.get("cvss_score"),
            cvss_vector=data.get("cvss_vector"),
            cvss_severity=data.get("cvss_severity"),
            epss_score=data.get("epss_score"),
            epss_percentile=data.get("epss_percentile"),
            epss_date=data.get("epss_date"),
            kev=data.get("kev") is True,
            kev_date_added=data.get("kev_date_added"),
            kev_due_date=data.get("kev_due_date"),
            kev_ransomware=data.get("kev_ransomware")
            if isinstance(data.get("kev_ransomware"), bool) else None,
            cwe_ids=_as_list(data.get("cwe_ids")),
            affected=_as_list(data.get("affected")),
            references=_as_list(data.get("references")),
            sources=_as_list(data.get("sources")),
            vendor=data.get("vendor"), product=data.get("product"),
            status=data.get("status"))

    def to_dict(self) -> dict[str, Any]:
        """Serializa o registro em dict pronto para JSON."""
        def iso(value: datetime | None) -> str | None:
            """Data em ISO-8601, ou None se ausente."""
            return value.isoformat() if value else None
        return {
            "id": self.canonical_id, "source_id": self.id, "cve_id": self.cve_id,
            "aliases": [a for a in self.all_ids if a != self.canonical_id],
            "title": self.title, "description": self.description,
            "published": iso(self.published), "modified": iso(self.modified),
            "cvss_score": self.cvss_score, "cvss_vector": self.cvss_vector,
            "cvss_severity": self.cvss_severity,
            "epss_score": self.epss_score, "epss_percentile": self.epss_percentile,
            "epss_date": iso(self.epss_date),
            "kev": self.kev, "kev_date_added": iso(self.kev_date_added),
            "kev_due_date": iso(self.kev_due_date),
            "kev_ransomware": self.kev_ransomware,
            "cwe_ids": list(self.cwe_ids),
            "affected": [pkg.to_dict() for pkg in self.affected],
            "references": list(self.references), "sources": list(self.sources),
            "vendor": self.vendor, "product": self.product, "status": self.status,
        }


@dataclass
class ParseResult:
    """Resultado de um conector: registros bons + quarentena (rejeitados)."""
    records: list[VulnerabilityRecord] = field(default_factory=list)
    rejected: int = 0
    errors: list[dict[str, Any]] = field(default_factory=list)

    @property
    def accepted(self) -> int:
        """Nº de registros aceitos no parse."""
        return len(self.records)

    @property
    def total(self) -> int:
        """Aceitos + rejeitados."""
        return self.accepted + self.rejected

    def _reject(self, where: Any, reason: str) -> None:
        """Conta item rejeitado em quarentena, guardando o motivo."""
        self.rejected += 1
        if len(self.errors) < MAX_ERRORS_KEPT:
            self.errors.append({"where": str(where)[:80], "error": reason[:200]})

    def to_dict(self) -> dict[str, Any]:
        """Serializa o resultado (contadores, erros e registros)."""
        return {"accepted": self.accepted, "rejected": self.rejected,
                "total": self.total, "errors": list(self.errors),
                "records": [r.to_dict() for r in self.records]}
