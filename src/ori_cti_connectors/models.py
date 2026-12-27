"""Modelo canônico de IOC e regras de normalização/dedupe/confiança/TTL.

Pacote original do ORI SIEM, somente biblioteca padrão. Nenhuma rede,
nenhuma chave: este módulo só valida e funde indicadores já obtidos
(por mock/fixture neste estágio; por transporte injetado no futuro).

Decisões de desenho:

- **Normalizar antes de deduplicar.** ``EVIL.example.invalid.``,
  ``hxxp://evil[.]example[.]invalid`` e ``203.0.113.099/24`` viram a
  forma canônica primeiro; a chave de dedupe é ``(tipo, valor)`` já
  normalizada. Sem isso, o mesmo IOC vindo de dois feeds contaria
  duas vezes e inflaria a confiança.
- **Confiança por fonte, fusão por OU probabilístico.**
  ``100 * (1 - prod(1 - ci/100))``: duas fontes independentes a 50
  geram 75. Reingerir a *mesma* fonte é idempotente (fica o maior
  valor daquela fonte), para re-sync de feed não inflar score.
- **TTL sempre presente.** Se o provedor não informa expiração, vale
  o TTL padrão do tipo (IP/URL envelhecem rápido; hash, devagar),
  contado a partir de ``last_seen``. Conector pode encurtar o TTL
  (ex.: reputação de IP do AbuseIPDB), nunca alongar além do padrão
  do tipo sem expiração explícita do provedor.
- **Decaimento (meia-vida) separado da expiração.** A confiança
  efetiva cai com a idade mesmo antes de expirar, para o motor de
  correlação ponderar IOC velho para baixo em vez de corte seco.
- **Quarentena, não exceção em lote.** Item inválido de um feed vira
  erro registrado no resultado; só payload com forma irreconhecível
  levanta :class:`ConnectorError`.
- **Limites anti-DoS**: comprimento de valor/tag/fonte, nº de tags,
  nº de itens por payload e nº de erros guardados têm teto. URL com
  credencial embutida é recusada (é vazamento/isca, não IOC limpo).
"""
from __future__ import annotations

import ipaddress
import math
import re
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any, Iterable
from urllib.parse import urlsplit, urlunsplit

# ------------------------------------------------------------------ limites
MAX_ITEMS_PER_PAYLOAD = 50_000
MAX_VALUE_LEN = 2_048
MAX_TAGS, MAX_TAG_LEN, MAX_SOURCE_LEN, MAX_EXTERNAL_IDS = 20, 64, 128, 20
MAX_ERRORS_KEPT = 100

IOC_TYPES = ("ipv4", "ipv6", "ipv4-cidr", "ipv6-cidr", "domain", "url",
             "email", "md5", "sha1", "sha256", "sha512")

# TTL padrão (dias) e meia-vida (dias) do decaimento, por tipo.
DEFAULT_TTL_DAYS = {"ipv4": 30, "ipv6": 30, "ipv4-cidr": 30, "ipv6-cidr": 30,
                    "domain": 90, "url": 30, "email": 90, "md5": 365,
                    "sha1": 365, "sha256": 365, "sha512": 365}
HALF_LIFE_DAYS = {k: float(v) for k, v in DEFAULT_TTL_DAYS.items()}

_HASH_LEN = {"md5": 32, "sha1": 40, "sha256": 64, "sha512": 128}

# Apelidos de tipo usados pelos provedores -> tipo canônico (None = inferir).
TYPE_ALIASES: dict[str, str | None] = {
    "ip": None, "ip-src": None, "ip-dst": None, "ipv4-addr": "ipv4",
    "ipv6-addr": "ipv6", "cidr": None, "domain-name": "domain",
    "hostname": "domain", "fqdn": "domain", "host": "domain",
    "uri": "url", "link": "url", "email-addr": "email",
    "email-src": "email", "email-dst": "email", "e-mail": "email",
    "hash": None, "file-hash": None, "filehash-md5": "md5",
    "filehash-sha1": "sha1", "filehash-sha256": "sha256",
    "md5_hash": "md5", "sha1_hash": "sha1", "sha256_hash": "sha256",
    "sha512_hash": "sha512", "ip:port": None, "ipv4": "ipv4", "ipv6": "ipv6",
}


class ConnectorError(ValueError):
    """Payload irreconhecível, IOC inválido ou transporte indisponível."""


def utcnow() -> datetime:
    """Agora em UTC, ciente de fuso."""
    return datetime.now(timezone.utc)


def aware(dt: datetime | None) -> datetime | None:
    """Garante fuso UTC num datetime (None passa direto)."""
    if dt is None:
        return None
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def parse_datetime(value: Any) -> datetime | None:
    """Aceita ISO-8601 (com ``Z``), ``AAAA-MM-DD HH:MM:SS`` (+``UTC``),
    data pura e epoch (s ou ms). ``None``/vazio -> ``None``."""
    if value in (None, ""):
        return None
    if isinstance(value, datetime):
        return aware(value)
    if isinstance(value, bool):
        raise ConnectorError(f"data inválida: {value!r}")
    if isinstance(value, (int, float)):
        seconds = float(value)
        if seconds > 10_000_000_000:  # epoch em milissegundos
            seconds /= 1000.0
        try:
            return datetime.fromtimestamp(seconds, tz=timezone.utc)
        except (OverflowError, OSError, ValueError) as exc:
            raise ConnectorError(f"epoch inválido: {value!r}") from exc
    text = str(value).strip()
    if re.fullmatch(r"\d{10}(\d{3})?", text):  # epoch s/ms como string (MISP)
        return parse_datetime(int(text))
    if text.endswith(" UTC"):
        text = text[:-4].strip()
    try:
        return aware(datetime.fromisoformat(text.replace("Z", "+00:00")))
    except ValueError:
        pass
    for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%d %H:%M", "%Y-%m-%d"):
        try:
            return datetime.strptime(text, fmt).replace(tzinfo=timezone.utc)
        except ValueError:
            continue
    raise ConnectorError(f"data inválida: {value!r}")


# ------------------------------------------------------------- normalização
_DEFANG = (("[.]", "."), ("(.)", "."), ("{.}", "."), ("[@]", "@"),
           ("[at]", "@"), ("(at)", "@"), ("[:]", ":"), ("[://]", "://"))


def refang(value: str) -> str:
    """Desfaz defang comum de relatório (``hxxp://a[.]b`` -> URL real).

    Só substituições textuais fixas — nunca interpreta o conteúdo.
    """
    text = value.strip().strip("'\"<>")
    low = text.lower()
    for bad, good in (("hxxps://", "https://"), ("hxxp://", "http://"),
                      ("hxxps[://]", "https://"), ("hxxp[://]", "http://")):
        if low.startswith(bad):
            text = good + text[len(bad):]
            break
    for bad, good in _DEFANG:
        text = text.replace(bad, good)
    return re.sub(r"\s*\[\.\]\s*", ".", text).strip()


def _norm_domain(value: str) -> str:
    """Valida/normaliza domínio (IDNA, wildcard, sem IP/TLD numérico)."""
    text = refang(value).lower().rstrip(".")
    wildcard = text.startswith("*.")
    if wildcard:
        text = text[2:]
    if not text or len(text) > 253 or any(c in text for c in " /\\:@_"):
        raise ConnectorError(f"domínio inválido: {value!r}")
    try:
        ipaddress.ip_address(text)
    except ValueError:
        pass
    else:
        raise ConnectorError(f"domínio é um IP: {value!r}")
    labels = text.split(".")
    if len(labels) < 2:
        raise ConnectorError(f"domínio sem TLD: {value!r}")
    out: list[str] = []
    for label in labels:
        if not label or len(label) > 63 or label[0] == "-" or label[-1] == "-":
            raise ConnectorError(f"rótulo de domínio inválido: {value!r}")
        try:
            ascii_label = label.encode("idna").decode("ascii")
        except (UnicodeError, ValueError) as exc:
            raise ConnectorError(f"domínio IDNA inválido: {value!r}") from exc
        if not re.fullmatch(r"[a-z0-9-]+", ascii_label):
            raise ConnectorError(f"rótulo de domínio inválido: {value!r}")
        out.append(ascii_label)
    if out[-1].isdigit():
        raise ConnectorError(f"TLD numérico inválido: {value!r}")
    return ("*." if wildcard else "") + ".".join(out)


def _norm_url(value: str) -> str:
    """Valida/normaliza URL http(s) sem credencial nem fragmento."""
    text = refang(value)
    if any(ord(c) < 0x20 or c == " " for c in text):
        raise ConnectorError(f"URL com espaço/controle: {value!r}")
    parts = urlsplit(text)
    scheme = parts.scheme.lower()
    if scheme not in ("http", "https") or not parts.hostname:
        raise ConnectorError(f"URL exige http/https e host: {value!r}")
    if parts.username or parts.password:
        raise ConnectorError("URL com credencial embutida recusada")
    host = parts.hostname.lower()
    try:
        host = str(ipaddress.ip_address(host))
        host_disp = f"[{host}]" if ":" in host else host
    except ValueError:
        host_disp = _norm_domain(host)
    try:
        port = parts.port
    except ValueError as exc:
        raise ConnectorError(f"URL com porta inválida: {value!r}") from exc
    default_port = 443 if scheme == "https" else 80
    netloc = host_disp + (f":{port}" if port and port != default_port else "")
    # fragmento fora: não identifica o recurso e só fragmenta o dedupe
    return urlunsplit((scheme, netloc, parts.path or "/", parts.query, ""))


def normalize_ioc(ioc_type: str, value: Any) -> tuple[str, str]:
    """Valida e normaliza; devolve ``(tipo_canônico, valor_normalizado)``.

    Tipo genérico/ausente (``ip``, ``hash``, ``cidr``) é inferido do
    valor. Levanta :class:`ConnectorError` para qualquer inválido.
    """
    if value is None:
        raise ConnectorError("valor de IOC ausente")
    text = refang(str(value))
    if not text or len(text) > MAX_VALUE_LEN:
        raise ConnectorError("valor de IOC vazio ou longo demais")
    kind_raw = str(ioc_type or "").strip().lower()
    kind = TYPE_ALIASES.get(kind_raw, kind_raw) or ""
    if kind and kind not in IOC_TYPES:
        raise ConnectorError(f"tipo de IOC não suportado: {ioc_type!r}")
    # tipo genérico declarado (ip/hash/cidr) restringe a inferência:
    # "ip-dst" com valor que não é IP é erro, não vira domínio
    generic = kind_raw if not kind else ""
    try:
        if kind in ("ipv4", "ipv6") or (not kind and generic not in
                                       ("cidr", "hash", "file-hash")):
            try:
                ip = ipaddress.ip_address(text)
            except ValueError:
                if kind or generic in ("ip", "ip-src", "ip-dst", "ip:port"):
                    raise ConnectorError(f"IP inválido: {value!r}") from None
            else:
                if ip.is_unspecified or ip.is_multicast:
                    raise ConnectorError(f"IP não utilizável como IOC: {value!r}")
                want = "ipv4" if ip.version == 4 else "ipv6"
                if kind and kind != want:
                    raise ConnectorError(f"tipo {kind} != valor {want}: {value!r}")
                return want, str(ip)
        if kind in ("ipv4-cidr", "ipv6-cidr", "") and "/" in text:
            net = ipaddress.ip_network(text, strict=False)
            if net.prefixlen == 0:
                raise ConnectorError("CIDR /0 recusado (casaria com tudo)")
            want = "ipv4-cidr" if net.version == 4 else "ipv6-cidr"
            if kind and kind != want:
                raise ConnectorError(f"tipo {kind} != valor {want}: {value!r}")
            return want, str(net)
        if kind in ("ipv4-cidr", "ipv6-cidr") or generic == "cidr":
            raise ConnectorError(f"CIDR inválido: {value!r}")
        if kind == "domain":
            return "domain", _norm_domain(text)
        if kind == "url":
            return "url", _norm_url(text)
        if kind == "email":
            local, sep, domain = text.lower().partition("@")
            if not sep or not local or len(local) > 64 or " " in text:
                raise ConnectorError(f"e-mail inválido: {value!r}")
            return "email", f"{local}@{_norm_domain(domain)}"
        if kind in _HASH_LEN or kind == "":
            low = text.lower()
            if re.fullmatch(r"[0-9a-f]+", low):
                for name, size in _HASH_LEN.items():
                    if len(low) == size and kind in ("", name):
                        return name, low
                if kind or generic in ("hash", "file-hash"):
                    raise ConnectorError(f"hash com tamanho errado: {value!r}")
            elif kind or generic in ("hash", "file-hash"):
                raise ConnectorError(f"hash não-hex: {value!r}")
        if kind == "" and not generic:
            if "://" in text:
                return "url", _norm_url(text)
            if "@" in text:
                return normalize_ioc("email", text)
            return "domain", _norm_domain(text)
    except ConnectorError:
        raise
    except (ValueError, UnicodeError) as exc:
        raise ConnectorError(f"IOC inválido ({ioc_type!r}): {value!r}") from exc
    raise ConnectorError(f"IOC inválido ({ioc_type!r}): {value!r}")


def parse_confidence(value: Any, default: float = 50.0) -> float:
    """0-100. ``<= 1`` é fração (0.85 -> 85); ``"90%"`` aceito.

    Fora da faixa, NaN/inf e bool são erro — score quebrado de feed
    não pode virar confiança alta por acidente de parse.
    """
    if value is None or value == "":
        return float(default)
    if isinstance(value, bool):
        raise ConnectorError(f"confiança inválida: {value!r}")
    if isinstance(value, str):
        value = value.strip().rstrip("%")
    try:
        num = float(value)
    except (TypeError, ValueError) as exc:
        raise ConnectorError(f"confiança inválida: {value!r}") from exc
    if math.isnan(num) or math.isinf(num) or num < 0 or num > 100:
        raise ConnectorError(f"confiança fora de 0-100: {value!r}")
    return round(num * 100 if num <= 1 else num, 2)


def clean_tags(raw: Any) -> list[str]:
    """Tags normalizadas (minúsculas, sem duplicata, com teto)."""
    if raw in (None, ""):
        return []
    if isinstance(raw, str):
        items: Iterable[Any] = re.split(r"[;|,]", raw)
    elif isinstance(raw, Iterable):
        items = raw
    else:
        items = [raw]
    tags: list[str] = []
    for item in items:
        if isinstance(item, dict):  # ex.: MISP {"name": "..."} / OpenCTI label
            item = item.get("name") or item.get("value") or ""
        tag = re.sub(r"\s+", "-", str(item).strip().lower())[:MAX_TAG_LEN]
        if tag and tag not in tags:
            tags.append(tag)
        if len(tags) >= MAX_TAGS:
            break
    return tags


# ------------------------------------------------------------------- modelo
@dataclass
class NormalizedIOC:
    """IOC canônico, já normalizado, com confiança por fonte e TTL."""

    type: str
    value: str
    confidence_by_source: dict[str, float] = field(default_factory=dict)
    first_seen: datetime = field(default_factory=utcnow)
    last_seen: datetime = field(default_factory=utcnow)
    valid_from: datetime | None = None
    valid_until: datetime | None = None  # None -> TTL padrão do tipo
    tags: list[str] = field(default_factory=list)
    external_ids: list[str] = field(default_factory=list)
    revoked: bool = False
    context: dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        """Valida tipo/confiança por fonte (NaN nunca vira score)."""
        if self.type not in IOC_TYPES:
            raise ConnectorError(f"tipo de IOC não suportado: {self.type!r}")
        if isinstance(self.confidence_by_source, str) or \
                not isinstance(self.confidence_by_source, dict):
            raise ConnectorError("confidence_by_source deve ser objeto "
                                 "{fonte: confiança}")
        cleaned: dict[str, float] = {}
        for name, conf in list(self.confidence_by_source.items())[:MAX_TAGS]:
            if not str(name).strip():
                continue
            # já é 0-100 aqui: validar sem reconverter fração (1.0
            # legítimo não pode virar 100); NaN/inf/bool são erro
            if isinstance(conf, bool):
                raise ConnectorError(f"confiança inválida: {conf!r}")
            try:
                num = float(conf)
            except (TypeError, ValueError) as exc:
                raise ConnectorError(f"confiança inválida: {conf!r}") from exc
            if not (0.0 <= num <= 100.0):
                raise ConnectorError(f"confiança fora de 0-100: {conf!r}")
            cleaned[str(name).strip()[:MAX_SOURCE_LEN]] = round(num, 2)
        self.confidence_by_source = cleaned
        self.tags = clean_tags(self.tags)
        if isinstance(self.external_ids, str):
            self.external_ids = [self.external_ids]
        self.external_ids = [str(e)[:MAX_SOURCE_LEN]
                             for e in self.external_ids if str(e).strip()
                             ][:MAX_EXTERNAL_IDS]
        self.first_seen = aware(self.first_seen) or utcnow()
        self.last_seen = aware(self.last_seen) or self.first_seen
        self.valid_from = aware(self.valid_from)
        self.valid_until = aware(self.valid_until)

    @property
    def key(self) -> tuple[str, str]:
        """Chave de dedupe: (tipo, valor já normalizado)."""
        return (self.type, self.value)

    @property
    def sources(self) -> list[str]:
        """Fontes que reportaram o IOC, ordenadas."""
        return sorted(self.confidence_by_source)

    @property
    def confidence(self) -> float:
        """Fusão OU-probabilístico das fontes (sem decaimento)."""
        if not self.confidence_by_source:
            return 50.0
        miss = 1.0
        for conf in self.confidence_by_source.values():
            miss *= 1.0 - conf / 100.0
        return round(100.0 * (1.0 - miss), 2)

    @property
    def expires_at(self) -> datetime:
        """Expiração explícita ou last_seen + TTL padrão do tipo."""
        if self.valid_until is not None:
            return self.valid_until
        return self.last_seen + timedelta(days=DEFAULT_TTL_DAYS[self.type])

    def is_active(self, at: datetime | None = None) -> bool:
        """True se válido no instante: não revogado nem expirado."""
        at = aware(at) or utcnow()
        if self.revoked:
            return False
        if self.valid_from and at < self.valid_from:
            return False
        return at < self.expires_at

    def effective_confidence(self, at: datetime | None = None) -> float:
        """Confiança com decaimento por meia-vida desde ``last_seen``."""
        at = aware(at) or utcnow()
        age_days = max(0.0, (at - self.last_seen).total_seconds() / 86_400)
        factor = 0.5 ** (age_days / HALF_LIFE_DAYS[self.type])
        return round(self.confidence * factor, 2)

    def merge(self, other: "NormalizedIOC") -> None:
        """Funde duplicata (mesma chave): fonte nova soma, mesma fonte
        fica o maior; janela temporal alarga; revogação é pegajosa."""
        if other.key != self.key:
            raise ConnectorError(f"merge de chaves distintas: {self.key} x {other.key}")
        for src, conf in other.confidence_by_source.items():
            self.confidence_by_source[src] = max(
                conf, self.confidence_by_source.get(src, 0.0))
        # expiração efetiva de cada lado ANTES de fundir a janela:
        # lado sem valid_until expira pelo TTL padrão a partir do
        # próprio last_seen, e isso também conta na fusão
        expiries = [self.expires_at, other.expires_at]
        has_explicit = self.valid_until is not None or other.valid_until is not None
        self.first_seen = min(self.first_seen, other.first_seen)
        self.last_seen = max(self.last_seen, other.last_seen)
        starts = [d for d in (self.valid_from, other.valid_from) if d]
        self.valid_from = min(starts) if starts else None
        # com alguma expiração explícita, fixa a mais tardia das
        # efetivas; sem nenhuma, segue TTL padrão sobre o last_seen
        # fundido (que já é o mais recente dos dois)
        self.valid_until = max(expiries) if has_explicit else None
        self.revoked = self.revoked or other.revoked
        for tag in other.tags:
            if tag not in self.tags and len(self.tags) < MAX_TAGS:
                self.tags.append(tag)
        for ext in other.external_ids:
            if ext not in self.external_ids and len(self.external_ids) < MAX_EXTERNAL_IDS:
                self.external_ids.append(ext)
        for ctx_key, ctx_val in other.context.items():
            self.context.setdefault(ctx_key, ctx_val)

    def to_record(self) -> dict[str, Any]:
        """Registro genérico compatível com ``IndicatorStore.add_record``
        do núcleo (``siem_soar.cti``) — ponte sem acoplar os pacotes."""
        # source é só a 1ª fonte (compat); a proveniência completa
        # vai em sources/confidence_by_source — juntar com "+" criava
        # feed fictício na reimportação
        return {
            "type": self.type, "value": self.value,
            "confidence": self.confidence,
            "confidence_by_source": dict(sorted(
                self.confidence_by_source.items())),
            "sources": self.sources,
            "source": self.sources[0] if self.sources else "cti",
            "first_seen": self.first_seen.isoformat(),
            "last_seen": self.last_seen.isoformat(),
            "valid_from": self.valid_from.isoformat() if self.valid_from else None,
            "valid_until": self.valid_until.isoformat() if self.valid_until else None,
            "expires_at": self.expires_at.isoformat(),
            "tags": list(self.tags), "revoked": self.revoked,
            "external_ids": list(self.external_ids),
            "id": self.external_ids[0] if self.external_ids else None,
        }

    def to_dict(self) -> dict[str, Any]:
        """Serializa o IOC em dict pronto para JSON."""
        return {
            "type": self.type, "value": self.value,
            "confidence": self.confidence,
            "confidence_by_source": dict(sorted(self.confidence_by_source.items())),
            "sources": self.sources,
            "first_seen": self.first_seen.isoformat(),
            "last_seen": self.last_seen.isoformat(),
            "valid_from": self.valid_from.isoformat() if self.valid_from else None,
            "valid_until": self.valid_until.isoformat() if self.valid_until else None,
            "expires_at": self.expires_at.isoformat(),
            "revoked": self.revoked, "tags": list(self.tags),
            "external_ids": list(self.external_ids),
            "context": dict(self.context),
        }


def make_ioc(ioc_type: str, value: Any, *, source: str, confidence: Any = 50,
             now: datetime | None = None, first_seen: Any = None,
             last_seen: Any = None, valid_from: Any = None,
             valid_until: Any = None, ttl_days: float | None = None,
             tags: Any = None, external_id: Any = None,
             revoked: bool = False,
             context: dict[str, Any] | None = None) -> NormalizedIOC:
    """Constrói IOC validado. ``ttl_days`` encurta (nunca alonga além
    do padrão do tipo, salvo ``valid_until`` explícito do provedor)."""
    now = aware(now) or utcnow()
    kind, normalized = normalize_ioc(ioc_type, value)
    src = str(source or "cti").strip()[:MAX_SOURCE_LEN] or "cti"
    conf = parse_confidence(confidence)
    first = parse_datetime(first_seen)
    last = parse_datetime(last_seen)
    if first is None and last is None:
        first = last = now
    elif first is None:      # só last_seen velho não renasce "agora"
        first = last
    elif last is None:
        last = first
    if last < first:
        first, last = last, first
    start = parse_datetime(valid_from)
    until = parse_datetime(valid_until)
    if until is None and ttl_days is not None:
        if isinstance(ttl_days, bool) or not (0 < float(ttl_days) <= 3650):
            raise ConnectorError(f"ttl_days fora de 0-3650: {ttl_days!r}")
        capped = min(float(ttl_days), float(DEFAULT_TTL_DAYS[kind]))
        until = last + timedelta(days=capped)
    if start and until and until <= start:
        raise ConnectorError("valid_until <= valid_from")
    ext = [str(external_id)[:MAX_SOURCE_LEN]] if external_id not in (None, "") else []
    return NormalizedIOC(
        type=kind, value=normalized, confidence_by_source={src: conf},
        first_seen=first, last_seen=last, valid_from=start, valid_until=until,
        tags=clean_tags(tags), external_ids=ext, revoked=bool(revoked),
        context=dict(context or {}))


# ------------------------------------------------------------- resultado/lote
@dataclass
class ConnectorResult:
    """Saída de um conector (ou da agregação de vários)."""

    provider: str
    iocs: list[NormalizedIOC] = field(default_factory=list)
    rejected: int = 0                     # quarentena (item inválido)
    skipped: int = 0                      # válido, mas fora de escopo
    errors: list[dict[str, Any]] = field(default_factory=list)

    @property
    def accepted(self) -> int:
        """Nº de IOCs aceitos no resultado."""
        return len(self.iocs)

    @property
    def total(self) -> int:
        """Aceitos + rejeitados + ignorados (skipped)."""
        return self.accepted + self.rejected + self.skipped

    def reject(self, where: Any, reason: str) -> None:
        """Conta item inválido em quarentena, guardando o motivo."""
        self.rejected += 1
        if len(self.errors) < MAX_ERRORS_KEPT:
            self.errors.append({"where": str(where)[:80], "error": str(reason)[:200]})

    def skip(self, where: Any, reason: str) -> None:
        """Conta item válido fora de escopo, guardando o motivo."""
        self.skipped += 1
        if len(self.errors) < MAX_ERRORS_KEPT:
            self.errors.append({"where": str(where)[:80], "skipped": str(reason)[:200]})

    def active(self, at: datetime | None = None,
               min_confidence: float = 0.0) -> list[NormalizedIOC]:
        """IOCs ativos no instante, acima da confiança efetiva mínima."""
        at = aware(at) or utcnow()
        return [i for i in self.iocs
                if i.is_active(at) and i.effective_confidence(at) >= min_confidence]

    def to_dict(self) -> dict[str, Any]:
        """Serializa o resultado (contadores, erros e IOCs)."""
        return {"provider": self.provider, "accepted": self.accepted,
                "rejected": self.rejected, "skipped": self.skipped,
                "total": self.total, "errors": list(self.errors),
                "iocs": [i.to_dict() for i in self.iocs]}


def dedupe_iocs(iocs: Iterable[NormalizedIOC]) -> list[NormalizedIOC]:
    """Dedupe por ``(tipo, valor normalizado)`` com fusão de confiança.

    Devolve lista ordenada por (tipo, valor) — saída determinística
    para teste, diff e auditoria. Não muta os IOCs de entrada além
    do primeiro de cada chave (que absorve as duplicatas).
    """
    by_key: dict[tuple[str, str], NormalizedIOC] = {}
    for ioc in iocs:
        existing = by_key.get(ioc.key)
        if existing is None:
            by_key[ioc.key] = ioc
        else:
            existing.merge(ioc)
    return [by_key[key] for key in sorted(by_key)]


def active_iocs(iocs: Iterable[NormalizedIOC], at: datetime | None = None,
                min_confidence: float = 0.0) -> list[NormalizedIOC]:
    """Filtra expirados/revogados/ainda-não-válidos e abaixo do limiar
    de confiança *efetiva* (com decaimento) no instante ``at``."""
    at = aware(at) or utcnow()
    return [i for i in iocs
            if i.is_active(at) and i.effective_confidence(at) >= min_confidence]
