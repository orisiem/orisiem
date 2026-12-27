"""Parsers de feeds de inteligencia e de vulnerabilidades.

Cada parser e uma funcao pura (texto -> objetos), testavel sem rede.
O download fica em :func:`orisiem.net.fetch_text`, que so aceita HTTPS
publico. Formatos suportados:

- CISA KEV (JSON) -> :class:`KevEntry`
- FIRST EPSS (CSV) -> :class:`EpssEntry`
- NVD 2.0 (JSON) -> :class:`NvdEntry`
- OSV.dev (JSON) -> :class:`OsvEntry`
- MISP (JSON de atributos) -> :class:`~orisiem.indicators.Indicator`
- STIX 2.1 (bundle) -> :class:`~orisiem.indicators.Indicator`
"""
from __future__ import annotations

import csv
import io
import json
import re
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any

from .errors import ParseError
from .indicators import Indicator


@dataclass(frozen=True, slots=True)
class KevEntry:
    """Entrada do catalogo CISA KEV (exploracao observada)."""

    cve: str
    vendor: str = ""
    product: str = ""
    name: str = ""
    date_added: str = ""
    due_date: str = ""
    ransomware: bool = False
    description: str = ""


@dataclass(frozen=True, slots=True)
class EpssEntry:
    """Score EPSS de um CVE (probabilidade de exploracao em 30 dias)."""

    cve: str
    score: float
    percentile: float | None = None


@dataclass(frozen=True, slots=True)
class NvdEntry:
    """Registro CVE do NVD."""

    cve: str
    cvss: float | None = None
    severity: str = ""
    description: str = ""
    published: str = ""
    modified: str = ""


@dataclass(frozen=True, slots=True)
class OsvEntry:
    """Advisory do OSV.dev (vulnerabilidade em pacote open source)."""

    osv_id: str
    aliases: tuple[str, ...] = ()
    summary: str = ""
    severity: str = ""
    fixed: tuple[str, ...] = ()


_SEVERITY_BY_SCORE = ((9.0, "critical"), (7.0, "high"), (4.0, "medium"), (0.1, "low"))


def _loads(text: str, label: str) -> Any:
    """json.loads com erro tipado (ParseError)."""
    try:
        return json.loads(text)
    except (json.JSONDecodeError, TypeError) as exc:
        raise ParseError(f"{label}: JSON invalido: {exc}") from exc


def _severity_from_score(score: float | None) -> str:
    """Traduz CVSS numerico para faixa textual (critical/high/medium/low)."""
    if score is None:
        return ""
    for limit, label in _SEVERITY_BY_SCORE:
        if score >= limit:
            return label
    return "none"


def parse_kev(text: str) -> list[KevEntry]:
    """Interpreta o JSON do catalogo CISA KEV."""
    data = _loads(text, "KEV")
    items = data.get("vulnerabilities") if isinstance(data, dict) else None
    out: list[KevEntry] = []
    for item in items or []:
        if not isinstance(item, dict) or not item.get("cveID"):
            continue
        out.append(KevEntry(
            cve=str(item["cveID"]).upper(),
            vendor=str(item.get("vendorProject", "")),
            product=str(item.get("product", "")),
            name=str(item.get("vulnerabilityName", "")),
            date_added=str(item.get("dateAdded", "")),
            due_date=str(item.get("dueDate", "")),
            ransomware=str(item.get("knownRansomwareCampaignUse", "")).lower() == "known",
            description=str(item.get("shortDescription", "")),
        ))
    return out


def parse_epss(text: str) -> list[EpssEntry]:
    """Interpreta o CSV do FIRST EPSS (ignora linhas de comentario com #)."""
    lines = [ln for ln in text.splitlines() if ln.strip() and not ln.startswith("#")]
    if not lines:
        return []
    out: list[EpssEntry] = []
    for row in csv.DictReader(io.StringIO("\n".join(lines))):
        cve = str(row.get("cve") or "").strip().upper()
        if not cve:
            continue
        try:
            score = float(row.get("epss") or 0)
        except ValueError:
            continue
        percentile: float | None = None
        raw_pct = str(row.get("percentile") or "").strip()
        if raw_pct:
            try:
                percentile = float(raw_pct)
            except ValueError:
                percentile = None
        out.append(EpssEntry(cve=cve, score=score, percentile=percentile))
    return out


def parse_nvd(text: str) -> list[NvdEntry]:
    """Interpreta o JSON 2.0 do NVD (CVSS v4/v3/v2, descricao em ingles)."""
    data = _loads(text, "NVD")
    items = data.get("vulnerabilities") if isinstance(data, dict) else None
    out: list[NvdEntry] = []
    for item in items or []:
        cve = item.get("cve") if isinstance(item, dict) else None
        if not isinstance(cve, dict) or not cve.get("id"):
            continue
        description = ""
        for desc in cve.get("descriptions") or []:
            if isinstance(desc, dict) and desc.get("lang") == "en":
                description = str(desc.get("value", ""))
                break
        score: float | None = None
        severity = ""
        metrics = cve.get("metrics") or {}
        for key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
            entries = metrics.get(key)
            if not entries:
                continue
            cvss_data = (entries[0] or {}).get("cvssData") or {}
            try:
                score = float(cvss_data.get("baseScore"))
            except (TypeError, ValueError):
                score = None
            severity = str(cvss_data.get("baseSeverity") or "").lower()
            break
        if not severity:
            severity = _severity_from_score(score)
        out.append(NvdEntry(
            cve=str(cve["id"]).upper(), cvss=score, severity=severity,
            description=description, published=str(cve.get("published", "")),
            modified=str(cve.get("lastModified", "")),
        ))
    return out


def parse_osv(text: str) -> list[OsvEntry]:
    """Interpreta JSON do OSV.dev: objeto unico, lista ou {'vulns': [...]}."""
    data = _loads(text, "OSV")
    if isinstance(data, dict) and "vulns" in data:
        items = data.get("vulns")
    elif isinstance(data, list):
        items = data
    else:
        items = [data]
    out: list[OsvEntry] = []
    for item in items or []:
        if not isinstance(item, dict) or not item.get("id"):
            continue
        severity = ""
        for sev in item.get("severity") or []:
            if isinstance(sev, dict) and sev.get("score"):
                severity = str(sev["score"])
                break
        fixed: list[str] = []
        for affected in item.get("affected") or []:
            for rng in (affected or {}).get("ranges") or []:
                for event in rng.get("events") or []:
                    if isinstance(event, dict) and "fixed" in event:
                        fixed.append(str(event["fixed"]))
        out.append(OsvEntry(
            osv_id=str(item["id"]),
            aliases=tuple(str(a) for a in item.get("aliases") or ()),
            summary=str(item.get("summary") or item.get("details") or ""),
            severity=severity, fixed=tuple(fixed),
        ))
    return out


_MISP_KIND = {
    "ip-src": "ip", "ip-dst": "ip", "ip": "ip",
    "ip-src|port": "ip", "ip-dst|port": "ip",
    "domain": "domain", "hostname": "domain", "domain|ip": "domain",
    "url": "url", "uri": "url", "link": "url",
    "sha256": "hash", "sha1": "hash", "md5": "hash", "filename|sha256": "hash",
}


def parse_misp_attributes(text: str, source: str = "misp") -> list[Indicator]:
    """Converte atributos MISP (JSON) em indicadores; tipos sem mapeamento sao ignorados.

    TLP vem da tag ``tlp:*``; ``to_ids`` eleva a confianca para 80 (senao 50).
    A validade (TTL) fica a criterio do operador: o timestamp do MISP e a
    data de alteracao, nao de expiracao.
    """
    data = _loads(text, "MISP")
    attrs = data.get("Attribute") if isinstance(data, dict) else data
    if attrs is None:
        return []
    out: list[Indicator] = []
    for attr in attrs or []:
        if not isinstance(attr, dict):
            continue
        value = str(attr.get("value") or "").strip()
        kind = _MISP_KIND.get(str(attr.get("type") or ""))
        if not value or not kind:
            continue
        tlp = "CLEAR"
        for tag in attr.get("Tag") or []:
            name = str((tag or {}).get("name") or "").lower()
            if name.startswith("tlp:"):
                tlp = name.split(":", 1)[1].upper()
                break
        out.append(Indicator(
            value=value, kind=kind, source=source,
            confidence=80 if attr.get("to_ids") else 50, tlp=tlp,
        ))
    return out


_STIX_PATTERN = re.compile(
    r"\[\s*([a-z0-9\-]+)\s*:\s*([^=\]]+?)\s*=\s*'([^']+)'", re.IGNORECASE)
_STIX_KIND = {
    "ipv4-addr": "ip", "ipv6-addr": "ip", "domain-name": "domain",
    "url": "url", "file": "hash",
}


def _parse_iso(value: Any) -> datetime | None:
    """Converte texto ISO-8601 em datetime UTC; invalido devolve None."""
    if not isinstance(value, str) or not value.strip():
        return None
    try:
        parsed = datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
    except ValueError:
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)


def parse_stix_indicators(text: str, source: str = "stix") -> list[Indicator]:
    """Extrai indicadores de um bundle STIX 2.1.

    Reconhece padroes simples ``[tipo:propriedade = 'valor']`` para
    ipv4-addr, ipv6-addr, domain-name, url e file (hash). Objetos de
    outro tipo sao ignorados.
    """
    data = _loads(text, "STIX")
    objects = data.get("objects") if isinstance(data, dict) else data
    out: list[Indicator] = []
    for obj in objects or []:
        if not isinstance(obj, dict) or obj.get("type") != "indicator":
            continue
        match = _STIX_PATTERN.search(str(obj.get("pattern") or ""))
        if not match:
            continue
        stix_type = match.group(1).lower()
        prop = match.group(2).lower()
        kind = _STIX_KIND.get(stix_type)
        if stix_type == "file" and "hash" not in prop:
            continue
        if not kind:
            continue
        confidence = obj.get("confidence")
        out.append(Indicator(
            value=match.group(3), kind=kind, source=source,
            confidence=int(confidence) if isinstance(confidence, (int, float)) else 50,
            tlp="CLEAR", valid_until=_parse_iso(obj.get("valid_until")),
        ))
    return out
