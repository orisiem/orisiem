# ori_feeds/models.py
"""Modelo canônico de indicador do ORI FEEDS.

Não cria modelo paralelo: usa o mesmo modelo do módulo CTI do ORI
(tipo + valor + proveniência), gravado na tabela `cti_indicators`.

v1.0.2 — `normalize` passa a aceitar os sufixos de tipo `:port` e `|port`
(estilo MISP) e a porta opcional no valor:
    normalize("ip:port", "45.155.205.233")        -> ("ip", "45.155.205.233")
    normalize("ip:port", "45.155.205.233:8080")   -> ("ip", "45.155.205.233")
    normalize("domain|port", "bad.example.com:443") -> ("domain", "bad.example.com")
"""
from __future__ import annotations

import hashlib
import ipaddress
import re
import time
from dataclasses import dataclass
from typing import Any, Iterable

MAX_VALUE_LEN = 2048
MIN_VALUE_LEN = 3

INDICATOR_TYPES = (
    "ip", "cidr", "domain", "url", "md5", "sha1", "sha256", "ja3", "email", "cve", "asn",
)

SEVERITY_RANK = {"info": 1, "low": 2, "medium": 3, "high": 4, "critical": 5}

_CONTROL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
_HEX = re.compile(r"^[0-9a-f]+$")
_DOMAIN = re.compile(r"^(?=.{1,253}$)([a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")
_CVE = re.compile(r"^CVE-\d{4}-\d{4,}$")
_URL = re.compile(r"^[a-z][a-z0-9+.-]*://\S+$")

# Sufixos de tipo que indicam porta (estilo MISP: "ip:port", "domain|port").
_PORT_SUFFIXES = (":port", "|port")

# Famílias em que a porta pode acompanhar o valor.
_PORT_STRIPPABLE = ("ip", "domain")


def now() -> int:
    return int(time.time())


def clean(value: Any) -> str:
    """Remove caracteres de controle, espaços nas pontas e trunca."""
    if not isinstance(value, str):
        value = str(value)
    value = _CONTROL.sub("", value).strip()
    return value[:MAX_VALUE_LEN]


def indicator_key(itype: str, value: str) -> str:
    """Chave estável de agrupamento/dedupe (usada na view deduplicada)."""
    return hashlib.sha256(f"{itype}|{value}".encode("utf-8")).hexdigest()[:32]


_TYPE_ALIASES = {
    "ip": "ip", "ipv4": "ip", "ipv6": "ip", "ip-src": "ip", "ip-dst": "ip",
    "ip-dst|port": "ip", "ip-src|port": "ip", "address": "ip",
    "cidr": "cidr", "netblock": "cidr", "subnet": "cidr",
    "domain": "domain", "hostname": "domain", "domain-name": "domain",
    "fqdn": "domain", "domain|ip": "domain",
    "url": "url", "uri": "url", "link": "url",
    "md5": "md5", "md5_hash": "md5", "md5-hash": "md5",
    "sha1": "sha1", "sha1_hash": "sha1", "sha1-hash": "sha1",
    "sha256": "sha256", "sha256_hash": "sha256", "sha256-hash": "sha256",
    "ja3": "ja3", "ja3-fingerprint-md5": "ja3", "ja3-hash": "ja3",
    "email": "email", "email-src": "email", "email-dst": "email",
    "cve": "cve", "vulnerability": "cve",
    "asn": "asn", "as": "asn",
}


def _strip_port(base: str, value: Any) -> str:
    """Remove a porta de `ip:porta`, `[v6]:porta` e `dominio:porta`.

    Devolve o valor sem alterações quando não há porta reconhecível.
    """
    s = clean(value)
    if not s or base not in _PORT_STRIPPABLE:
        return s

    if base == "ip":
        # IPv6 entre colchetes: "[2001:db8::1]:443" -> "2001:db8::1"
        if s.startswith("[") and "]" in s:
            return s[1:s.index("]")]
        try:
            ipaddress.ip_address(s)
            return s          # já é um IP válido, sem porta
        except ValueError:
            pass
        # "ip:porta" — um único ':' e porta numérica
        if s.count(":") == 1:
            host, _, port = s.rpartition(":")
            if port.isdigit():
                return host
        return s

    # domain
    if s.count(":") == 1:
        host, _, port = s.rpartition(":")
        if port.isdigit():
            return host
    return s


def normalize(itype: str, value: Any) -> tuple[str, str] | None:
    """Normaliza e valida (tipo, valor). Retorna None se inválido.

    Aceita sufixos de tipo `:port` / `|port` (estilo MISP), removendo a porta
    do valor. Um IP/domínio válido nunca retorna None só por trazer porta.
    """
    it = (itype or "").strip().lower()
    v = value

    for mark in _PORT_SUFFIXES:
        if it.endswith(mark):
            base = it[: -len(mark)].strip()
            base = _TYPE_ALIASES.get(base, base)
            v = _strip_port(base, v)
            it = base
            break

    itype = _TYPE_ALIASES.get(it, it)
    value = clean(v)
    if not value or len(value) < MIN_VALUE_LEN:
        return None

    if itype == "ip":
        try:
            return "ip", str(ipaddress.ip_address(value.strip("[]")))
        except ValueError:
            return None
    if itype == "cidr":
        try:
            return "cidr", str(ipaddress.ip_network(value, strict=False))
        except ValueError:
            return None
    if itype == "domain":
        v2 = value.rstrip(".").lower()
        try:
            v2 = v2.encode("idna").decode("ascii")
        except (UnicodeError, UnicodeDecodeError):
            return None
        return ("domain", v2) if _DOMAIN.match(v2) else None
    if itype == "url":
        v2 = value.strip()
        if not _URL.match(v2.lower()):
            return None
        scheme, _, rest = v2.partition("://")
        host, sep, tail = rest.partition("/")
        return "url", f"{scheme.lower()}://{host.lower()}{sep}{tail}"
    if itype in ("md5", "sha1", "sha256"):
        v2 = value.lower()
        size = {"md5": 32, "sha1": 40, "sha256": 64}[itype]
        return (itype, v2) if len(v2) == size and _HEX.match(v2) else None
    if itype == "ja3":
        v2 = value.lower()
        return ("ja3", v2) if len(v2) == 32 and _HEX.match(v2) else None
    if itype == "email":
        v2 = value.lower()
        return ("email", v2) if "@" in v2 and " " not in v2 and len(v2) <= 320 else None
    if itype == "cve":
        v2 = value.upper()
        return ("cve", v2) if _CVE.match(v2) else None
    if itype == "asn":
        v2 = value.upper().replace("AS", "").strip()
        return ("asn", f"AS{int(v2)}") if v2.isdigit() else None
    return None


def guess_type(value: Any) -> str | None:
    """Inferência de tipo para fontes textuais mistas (itype='auto')."""
    v = clean(value)
    if not v:
        return None
    if _CVE.match(v.upper()):
        return "cve"
    if "://" in v:
        return "url"
    try:
        ipaddress.ip_network(v, strict=False)
        return "cidr" if "/" in v else "ip"
    except ValueError:
        pass
    low = v.lower()
    if _HEX.match(low):
        if len(low) == 32:
            return "md5"
        if len(low) == 40:
            return "sha1"
        if len(low) == 64:
            return "sha256"
    if _DOMAIN.match(low.rstrip(".")):
        return "domain"
    if "@" in v and " " not in v:
        return "email"
    return None


def severity_from_confidence(confidence: int) -> str:
    if confidence >= 90:
        return "high"
    if confidence >= 70:
        return "medium"
    if confidence >= 50:
        return "low"
    return "info"


@dataclass
class RawIndicator:
    """Saída bruta de um parser, antes de normalização e enriquecimento."""
    itype: str
    value: str
    tags: tuple[str, ...] = ()
    confidence: int | None = None
    severity: str | None = None
    ttl_days: int | None = None
    first_seen: int | None = None
    last_seen: int | None = None


@dataclass(frozen=True)
class Indicator:
    """Indicador canônico do ORI (idêntico ao modelo do módulo CTI)."""
    itype: str
    value: str
    feed_id: str
    confidence: int
    severity: str
    ttl_days: int
    first_seen: int
    last_seen: int
    expires_at: int
    source: str
    source_url: str
    license: str
    tags: tuple[str, ...] = ()
    ingested_at: int = 0

    @property
    def key(self) -> str:
        return indicator_key(self.itype, self.value)

    def row_bytes(self) -> int:
        """Custo aproximado em disco desta linha (valor + metadados fixos)."""
        return 180 + len(self.value) + len(",".join(self.tags)) + 2 * len(self.feed_id)

    def as_tuple(self) -> tuple:
        return (
            self.key, self.itype, self.value, self.feed_id, self.confidence, self.severity,
            self.first_seen, self.last_seen, self.expires_at, self.source, self.source_url,
            self.license, ",".join(self.tags), self.ingested_at, self.row_bytes(),
        )


def make_indicator(raw: RawIndicator, feed: Any, *, ts: int | None = None) -> Indicator | None:
    """Converte um RawIndicator em Indicator canônico usando os metadados do feed."""
    ts = now() if ts is None else ts
    norm = normalize(raw.itype, raw.value)
    if norm is None:
        return None
    itype, value = norm

    confidence = int(raw.confidence if raw.confidence is not None else feed.confidence)
    confidence = max(0, min(100, confidence))
    severity = (raw.severity or feed.severity or severity_from_confidence(confidence)).lower()
    if severity not in SEVERITY_RANK:
        severity = severity_from_confidence(confidence)

    ttl_days = int(raw.ttl_days if raw.ttl_days is not None else feed.ttl_days)
    ttl_days = max(1, min(3650, ttl_days))

    first_seen = int(raw.first_seen or ts)
    last_seen = int(raw.last_seen or ts)
    if first_seen > last_seen:
        first_seen = last_seen

    return Indicator(
        itype=itype,
        value=value,
        feed_id=feed.feed_id,
        confidence=confidence,
        severity=severity,
        ttl_days=ttl_days,
        first_seen=first_seen,
        last_seen=last_seen,
        expires_at=last_seen + ttl_days * 86400,
        source=feed.org,
        source_url=feed.terms_url or feed.url,
        license=feed.license,
        tags=tuple(sorted({clean(t) for t in raw.tags if clean(t)})),
        ingested_at=ts,
    )


def dedupe_batch(items: Iterable[Indicator]) -> list[Indicator]:
    """Dedupe dentro do mesmo lote, mantendo a maior confiança e a maior validade."""
    best: dict[tuple[str, str], Indicator] = {}
    for ind in items:
        k = (ind.itype, ind.value)
        cur = best.get(k)
        if cur is None:
            best[k] = ind
            continue
        if ind.confidence > cur.confidence or ind.expires_at > cur.expires_at:
            best[k] = Indicator(
                **{
                    **ind.__dict__,
                    "first_seen": min(cur.first_seen, ind.first_seen),
                    "last_seen": max(cur.last_seen, ind.last_seen),
                    "confidence": max(cur.confidence, ind.confidence),
                    "expires_at": max(cur.expires_at, ind.expires_at),
                    "tags": tuple(sorted(set(cur.tags) | set(ind.tags))),
                }
            )
    return list(best.values())