"""Modelo canônico de indicador: tipos, normalização, validação e dedupe."""
from __future__ import annotations

import ipaddress
import re
from urllib.parse import urlsplit, urlunsplit

from .core import ValidacaoError

ORDEM_TLP = {"WHITE": 0, "GREEN": 1, "AMBER": 2, "RED": 3}

PESO_CONFIABILIDADE = {"A": 90, "B": 80, "C": 65, "D": 50, "E": 35, "F": 20}

TIPOS = {
    "ip":            {"rotulo": "Endereço IP",         "ttl_dias": 30,  "meia_vida_dias": 14},
    "dominio":       {"rotulo": "Domínio",             "ttl_dias": 60,  "meia_vida_dias": 30},
    "url":           {"rotulo": "URL",                 "ttl_dias": 30,  "meia_vida_dias": 14},
    "hash_md5":      {"rotulo": "Hash MD5",            "ttl_dias": 365, "meia_vida_dias": 180},
    "hash_sha1":     {"rotulo": "Hash SHA-1",          "ttl_dias": 365, "meia_vida_dias": 180},
    "hash_sha256":   {"rotulo": "Hash SHA-256",        "ttl_dias": 365, "meia_vida_dias": 180},
    "arquivo":       {"rotulo": "Arquivo",             "ttl_dias": 90,  "meia_vida_dias": 45},
    "email":         {"rotulo": "E-mail",              "ttl_dias": 60,  "meia_vida_dias": 30},
    "cve":           {"rotulo": "CVE",                 "ttl_dias": 720, "meia_vida_dias": 365},
    "asn":           {"rotulo": "ASN",                 "ttl_dias": 180, "meia_vida_dias": 90},
    "carteira":      {"rotulo": "Carteira",            "ttl_dias": 365, "meia_vida_dias": 180},
    "chave_registro":{"rotulo": "Chave de registro",   "ttl_dias": 365, "meia_vida_dias": 180},
    "processo":      {"rotulo": "Processo",            "ttl_dias": 180, "meia_vida_dias": 90},
}

_RE_DOM = re.compile(r"^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$")
_RE_EMAIL = re.compile(r"[^@\s]+@[^@\s]+\.[a-z0-9-]+")
_RE_CVE = re.compile(r"CVE-\d{4}-\d{4,7}")
_RE_CHAVE = re.compile(r"[A-Z0-9_\-\.]{2,255}")


def normalizar(tipo: str, valor) -> str:
    """Normaliza e valida o valor de acordo com o tipo canônico."""
    if valor is None:
        raise ValidacaoError("valor do indicador é obrigatório")
    v = str(valor).strip()
    if not v:
        raise ValidacaoError("valor do indicador vazio")

    if tipo == "ip":
        try:
            if "/" in v:
                return str(ipaddress.ip_network(v, strict=False))
            return str(ipaddress.ip_address(v))
        except ValueError as exc:
            raise ValidacaoError(f"IP inválido: {v}") from exc

    if tipo == "dominio":
        d = v.lower().rstrip(".")
        if d.startswith("*."):
            d = d[2:]
        if not _RE_DOM.match(d):
            raise ValidacaoError(f"domínio inválido: {v}")
        return d

    if tipo == "url":
        p = urlsplit(v)
        if p.scheme.lower() not in ("http", "https") or not p.netloc:
            raise ValidacaoError(f"URL inválida: {v}")
        return urlunsplit((p.scheme.lower(), p.netloc.lower(), p.path or "/", p.query, ""))

    if tipo in ("hash_md5", "hash_sha1", "hash_sha256"):
        tam = {"hash_md5": 32, "hash_sha1": 40, "hash_sha256": 64}[tipo]
        h = v.lower()
        if not re.fullmatch(rf"[0-9a-f]{{{tam}}}", h):
            raise ValidacaoError(f"{tipo} inválido: {v}")
        return h

    if tipo == "arquivo":
        return re.sub(r"/+", "/", v.replace("\\", "/")).lower()

    if tipo == "email":
        e = v.lower()
        if not _RE_EMAIL.fullmatch(e):
            raise ValidacaoError(f"e-mail inválido: {v}")
        return e

    if tipo == "cve":
        c = v.upper()
        if not _RE_CVE.fullmatch(c):
            raise ValidacaoError(f"CVE inválido: {v}")
        return c

    if tipo == "asn":
        a = v.upper()
        if a.startswith("AS"):
            a = a[2:]
        if not a.isdigit():
            raise ValidacaoError(f"ASN inválido: {v}")
        return f"AS{int(a)}"

    if tipo == "carteira":
        w = v.strip()
        if w.lower().startswith("0x"):
            w = "0x" + w[2:].lower()
            if not re.fullmatch(r"0x[0-9a-f]{40}", w):
                raise ValidacaoError(f"carteira inválida: {v}")
            return w
        if re.fullmatch(r"[A-Za-z0-9:_-]{16,128}", w):
            return w
        raise ValidacaoError(f"carteira inválida: {v}")

    if tipo == "chave_registro":
        k = v.upper()
        if not _RE_CHAVE.fullmatch(k):
            raise ValidacaoError(f"chave de registro inválida: {v}")
        return k

    if tipo == "processo":
        return re.sub(r"\s+", " ", v).lower()[:260]

    raise ValidacaoError(f"tipo de indicador desconhecido: {tipo}")


def inferir_tipo(valor) -> str | None:
    """Tenta inferir o tipo canônico a partir do valor bruto."""
    v = str(valor or "").strip()
    if not v:
        return None
    if _RE_CVE.fullmatch(v.upper()):
        return "cve"
    if re.fullmatch(r"[0-9a-fA-F]{32}", v):
        return "hash_md5"
    if re.fullmatch(r"[0-9a-fA-F]{40}", v):
        return "hash_sha1"
    if re.fullmatch(r"[0-9a-fA-F]{64}", v):
        return "hash_sha256"
    if v.lower().startswith(("http://", "https://")):
        return "url"
    if "/" in v:
        try:
            ipaddress.ip_network(v, strict=False)
            return "ip"
        except ValueError:
            pass
    try:
        ipaddress.ip_address(v)
        return "ip"
    except ValueError:
        pass
    if "@" in v and "." in v:
        return "email"
    if _RE_DOM.match(v.lower().rstrip(".")):
        return "dominio"
    return None


def chave_dedupe(source_id, tipo: str, valor_norm: str) -> str:
    """Chave de deduplicação: feed+fonte, tipo e valor normalizado."""
    return f"{int(source_id)}:{tipo}:{valor_norm}"