# ori_feeds/quality.py
"""Qualidade: allowlist, supressão de bogons, confiança e proveniência.

Integra-se ao CTI do ORI sem criar modelo paralelo: todo indicador aceito é um
`models.Indicator` (mesmo modelo canônico) gravado em `cti_indicators` com
proveniência (fonte, URL, licença) e confiança derivada da confiabilidade do feed.

Ordem de filtragem em `quality_check`:
  1. bogon estrutural (faixa privada/reservada, domínio reservado) -> 'bogon'
  2. allowlist (exato, sufixo, CIDR, regex)                        -> 'allowlisted'
  3. expiração por TTL                                             -> 'expired'

Bogon vem antes da allowlist de propósito: faixa não roteável nunca é
indicador de ameaça, independentemente do que o analista liberar. A allowlist
atua sobre valores públicos (ex.: *.gov.br, domínios da própria empresa).
"""
from __future__ import annotations

import ipaddress
import os
import re
import urllib.parse
from dataclasses import dataclass, field, replace
from typing import Iterable

from . import store
from .models import (
    Indicator, RawIndicator, dedupe_batch, make_indicator,
    severity_from_confidence, now as _now,
)
from .models import normalize as _normalize_core

# Faixas não roteáveis/internas e domínios reservados: nunca são ameaça.
DEFAULT_ALLOWLIST: tuple[str, ...] = (
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8",
    "169.254.0.0/16", "100.64.0.0/10", "224.0.0.0/4", "240.0.0.0/4",
    "::1/128", "fc00::/7", "fe80::/10", "ff00::/8",
    "*.local", "*.internal", "*.invalid", "*.localhost", "*.test", "*.example",
)

_INVALID_SUFFIXES = (".local", ".internal", ".invalid", ".localhost", ".test", ".example", ".arpa")

# --------------------------------------------------------------------------
# normalização com suporte a tipos "<tipo>:port" e "<tipo>|port" (estilo MISP)
# --------------------------------------------------------------------------
_PORT_SUFFIXES = (":port", "|port")

_PORT_BASE = {
    "ip": "ip", "ipv4": "ip", "ipv6": "ip", "ip-src": "ip", "ip-dst": "ip",
    "address": "ip",
    "domain": "domain", "hostname": "domain", "fqdn": "domain",
    "domain-name": "domain",
}

_IP_FAMILY = ("ip",)
_DOMAIN_FAMILY = ("domain",)


def _strip_port(base: str, value) -> str:
    """Remove a porta de 'ip:porta', '[v6]:porta' e 'dominio:porta'."""
    s = str(value or "").strip()
    if not s:
        return s
    if base in _IP_FAMILY:
        if s.startswith("[") and "]" in s:
            return s[1:s.index("]")]
        try:
            ipaddress.ip_address(s)
            return s
        except ValueError:
            pass
        # não é IP puro: tenta ip:porta (apenas um ':' separador)
        if s.count(":") == 1:
            host, _, port = s.rpartition(":")
            if port.isdigit():
                return host
        return s
    if base in _DOMAIN_FAMILY:
        if s.count(":") == 1:
            host, _, port = s.rpartition(":")
            if port.isdigit():
                return host
        return s
    return s


def normalize(itype, value):
    """Normaliza (tipo, valor) aceitando os sufixos ':port' e '|port'.

    `normalize("ip:port", "45.155.205.233")`        -> ("ip", "45.155.205.233")
    `normalize("ip:port", "45.155.205.233:8080")`   -> ("ip", "45.155.205.233")
    `normalize("domain|port", "bad.example.com:443")` -> ("domain", "bad.example.com")
    """
    it = (itype or "").strip().lower()
    v = value
    for mark in _PORT_SUFFIXES:
        if it.endswith(mark):
            base = _PORT_BASE.get(it[:-len(mark)], it[:-len(mark)])
            v = _strip_port(base, value)
            it = base
            break
    return _normalize_core(it, v)


@dataclass
class QualityStats:
    received: int = 0
    invalid: int = 0
    allowlisted: int = 0
    bogon: int = 0
    expired: int = 0
    duplicates: int = 0
    accepted: int = 0
    reasons: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        return self.__dict__.copy()


# --------------------------------------------------------------------------
# allowlist
# --------------------------------------------------------------------------
class Allowlist:
    """Padrões: exato, sufixo (`*.dominio`), CIDR e regex (`re:...`)."""

    def __init__(self, patterns: Iterable[str] = ()):
        self.exact: set[str] = set()
        self.suffixes: list[str] = []
        self.networks: list = []
        self.regexes: list = []
        for p in patterns:
            self.add(p)

    def add(self, pattern: str) -> None:
        p = (pattern or "").strip()
        if not p or p.startswith("#"):
            return
        if p.startswith("re:"):
            try:
                self.regexes.append(re.compile(p[3:]))
            except re.error:
                return
        elif p.startswith("*."):
            self.suffixes.append(p[1:].lower())
        elif "/" in p:
            try:
                self.networks.append(ipaddress.ip_network(p, strict=False))
            except ValueError:
                self.exact.add(p.lower())
        else:
            self.exact.add(p.lower())

    def match(self, itype: str, value: str) -> str | None:
        v = value.lower()
        if v in self.exact:
            return v
        host = ""
        if itype in ("domain", "email"):
            host = v.split("@")[-1] if itype == "email" else v
        elif itype == "url":
            try:
                host = (urllib.parse.urlsplit(value).hostname or "").lower()
            except ValueError:
                host = ""
        if host:
            for suf in self.suffixes:
                if host == suf.lstrip(".") or host.endswith(suf):
                    return "*" + suf
        if itype in ("ip", "cidr"):
            try:
                net = ipaddress.ip_network(value, strict=False)
            except ValueError:
                net = None
            if net is not None:
                for allowed in self.networks:
                    if allowed.version != net.version:
                        continue
                    try:
                        if net.subnet_of(allowed):
                            return str(allowed)
                    except (TypeError, ValueError):
                        continue
        for rx in self.regexes:
            if rx.search(v):
                return "re:" + rx.pattern
        return None

    def __len__(self) -> int:
        return len(self.exact) + len(self.suffixes) + len(self.networks) + len(self.regexes)


def build_allowlist(conn, config) -> Allowlist:
    """Padrões padrão + banco + arquivo + extras da configuração."""
    al = Allowlist(DEFAULT_ALLOWLIST)
    for p in getattr(config, "allowlist_extra", ()) or ():
        al.add(p)
    path = getattr(config, "allowlist_file", "") or ""
    if path and os.path.exists(path):
        try:
            with open(path, "r", encoding="utf-8") as fh:
                for line in fh:
                    al.add(line.split("#", 1)[0].strip())
        except OSError:
            pass
    try:
        for p in store.allowlist_patterns(conn):
            al.add(p)
    except Exception:
        pass
    return al


# --------------------------------------------------------------------------
# bogons estruturais
# --------------------------------------------------------------------------
def is_bogon_ip(value: str) -> bool:
    try:
        ip = ipaddress.ip_address(value)
    except ValueError:
        return True
    return (ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_multicast
            or ip.is_reserved or ip.is_unspecified)


def is_bogon_cidr(value: str) -> bool:
    try:
        net = ipaddress.ip_network(value, strict=False)
    except ValueError:
        return True
    return (net.is_private or net.is_loopback or net.is_link_local
            or net.is_multicast or net.is_reserved)


def is_bogon_domain(value: str) -> bool:
    v = value.lower().rstrip(".")
    if "." not in v:
        return True
    return v.endswith(_INVALID_SUFFIXES)


def is_bogon(itype: str, value: str) -> bool:
    if itype == "ip":
        return is_bogon_ip(value)
    if itype == "cidr":
        return is_bogon_cidr(value)
    if itype == "domain":
        return is_bogon_domain(value)
    return False


def quality_check(ind: Indicator, allowlist: Allowlist) -> str | None:
    """Retorna o motivo da rejeição ('bogon'/'allowlisted') ou None.

    Bogon é avaliado primeiro: faixa privada/reservada e domínio reservado
    nunca são indicador de ameaça, mesmo que o analista libere o padrão.
    """
    if is_bogon(ind.itype, ind.value):
        return "bogon"
    if allowlist.match(ind.itype, ind.value):
        return "allowlisted"
    return None


# --------------------------------------------------------------------------
# confiança
# --------------------------------------------------------------------------
def cap_confidence(ind: Indicator, feed) -> Indicator:
    """Confiança nunca supera o teto ditado pela confiabilidade histórica do feed."""
    rel = int(getattr(feed, "reliability", 3))
    cap = 100 if rel >= 4 else (75 if rel == 3 else 60)
    if ind.confidence > cap:
        return replace(ind, confidence=cap, severity=severity_from_confidence(cap))
    return ind


# --------------------------------------------------------------------------
# lote
# --------------------------------------------------------------------------
def prepare_batch(raws: Iterable[RawIndicator], feed, allowlist: Allowlist | None = None,
                  now: int | None = None) -> tuple[list[Indicator], QualityStats]:
    """Normaliza, filtra (bogon/allowlist/TTL), limita confiança e deduplica."""
    now = _now() if now is None else int(now)
    allowlist = allowlist or Allowlist(DEFAULT_ALLOWLIST)
    raws = list(raws)
    stats = QualityStats(received=len(raws))
    accepted: list[Indicator] = []

    for raw in raws:
        ind = make_indicator(raw, feed, ts=now)
        if ind is None:
            stats.invalid += 1
            continue
        reason = quality_check(ind, allowlist)
        if reason:
            setattr(stats, reason, getattr(stats, reason) + 1)
            stats.reasons[reason] = stats.reasons.get(reason, 0) + 1
            continue
        if ind.expires_at <= now:
            stats.expired += 1
            continue
        accepted.append(cap_confidence(ind, feed))

    merged = dedupe_batch(accepted)
    stats.duplicates = len(accepted) - len(merged)
    stats.accepted = len(merged)
    return merged, stats


# --------------------------------------------------------------------------
# integração com o CTI existente
# --------------------------------------------------------------------------
def cti_row(ind: Indicator) -> dict:
    """Linha no formato canônico do CTI (mesmos campos, sem tabela paralela)."""
    return {
        "itype": ind.itype,
        "value": ind.value,
        "feed_id": ind.feed_id,
        "confidence": ind.confidence,
        "severity": ind.severity,
        "first_seen": ind.first_seen,
        "last_seen": ind.last_seen,
        "expires_at": ind.expires_at,
        "of_key": store.row_key(ind),
        "of_source": ind.source,
        "of_source_url": ind.source_url,
        "of_license": ind.license,
        "of_tags": ",".join(ind.tags),
        "of_ingested_at": ind.ingested_at,
        "of_bytes": ind.row_bytes(),
    }


def explain(conn, value: str, itype: str | None = None) -> list[dict]:
    """Proveniência completa de um indicador (todas as fontes que o viram)."""
    rows = store.find(conn, value=value, itype=itype, limit=50)
    out = []
    for r in rows:
        out.append({
            "feed_id": r["feed_id"],
            "itype": r["itype"],
            "value": r["value"],
            "confidence": r["confidence"],
            "severity": r["severity"],
            "source": r["of_source"],
            "source_url": r["of_source_url"],
            "license": r["of_license"],
            "tags": r["of_tags"],
            "first_seen": r["first_seen"],
            "last_seen": r["last_seen"],
            "expires_at": r["expires_at"],
            "ingested_at": r["of_ingested_at"],
        })
    return out


def corroboration(conn, itype: str, value: str) -> int:
    """Quantas fontes distintas reportam o mesmo indicador (corroboração)."""
    row = conn.execute(
        "SELECT COUNT(DISTINCT feed_id) AS n FROM cti_indicators "
        "WHERE itype = ? AND value = ? AND feed_id IS NOT NULL", (itype, value)).fetchone()
    return int(row["n"] or 0)