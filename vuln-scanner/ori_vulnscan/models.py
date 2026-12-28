# ori_vulnscan/models.py
"""Modelo de domínio do ORI VULN SCANNER (somente biblioteca padrão)."""
from __future__ import annotations

import dataclasses as dc
import datetime as dt
import enum
import json
import uuid
from typing import Any

UTC = dt.timezone.utc


def utcnow() -> dt.datetime:
    """Relógio único do pacote (injetável nos testes)."""
    return dt.datetime.now(UTC)


def iso(ts: dt.datetime) -> str:
    return ts.astimezone(UTC).isoformat(timespec="seconds")


def parse_iso(text: str) -> dt.datetime:
    ts = dt.datetime.fromisoformat(text)
    return ts if ts.tzinfo else ts.replace(tzinfo=UTC)


def new_id(prefix: str) -> str:
    return f"{prefix}_{uuid.uuid4().hex[:12]}"


def _default(o: Any) -> Any:
    if isinstance(o, enum.Enum):
        return o.value
    if isinstance(o, (dt.datetime, dt.date)):
        return o.isoformat()
    if dc.is_dataclass(o):
        return dc.asdict(o)
    raise TypeError(f"tipo nao serializavel: {type(o)!r}")


def dumps(obj: Any) -> str:
    return json.dumps(obj, default=_default, ensure_ascii=False, sort_keys=True)


def from_dict(cls, data: dict):
    """Reconstroi dataclass ignorando chaves desconhecidas (evolucao de schema)."""
    names = {f.name for f in dc.fields(cls)}
    return cls(**{k: v for k, v in data.items() if k in names})


class Severity(str, enum.Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


SEVERITY_RANK = {
    Severity.CRITICAL: 4, Severity.HIGH: 3, Severity.MEDIUM: 2,
    Severity.LOW: 1, Severity.INFO: 0,
}

#: SLA de correcao por severidade, em dias.
SLA_DAYS = {
    Severity.CRITICAL: 7, Severity.HIGH: 15, Severity.MEDIUM: 30,
    Severity.LOW: 90, Severity.INFO: 180,
}


class Lifecycle(str, enum.Enum):
    OPEN = "aberto"
    IN_PROGRESS = "em_correcao"
    RETEST = "re_teste"
    ACCEPTED = "aceito"
    RESOLVED = "resolvido"


class Exposure(str, enum.Enum):
    INTERNET = "internet"
    INTERNAL = "internal"
    ISOLATED = "isolated"


class Criticality(str, enum.Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


class ScanStatus(str, enum.Enum):
    COMPLETED = "concluida"
    DRY_RUN = "simulacao"
    BLOCKED = "bloqueada"


DEFAULT_PORTS = [
    21, 22, 23, 25, 53, 80, 110, 143, 389, 443, 445, 465, 587, 636, 993, 995,
    1433, 1521, 2049, 2375, 3306, 3389, 5432, 5900, 6379, 8000, 8009, 8080,
    8443, 9200, 11211, 27017,
]


@dc.dataclass
class Tenant:
    id: str
    name: str
    created_at: str = dc.field(default_factory=lambda: iso(utcnow()))
    notes: str = ""


@dc.dataclass
class Target:
    """Alvo autorizado. `authorization_ref` e obrigatorio (ticket/contrato)."""
    id: str
    tenant_id: str
    value: str                      # IP, CIDR ou hostname
    authorization_ref: str = ""
    authorized: bool = False
    asset_id: str | None = None     # vinculo com o inventario do ORI
    criticality: str = Criticality.MEDIUM.value
    exposure: str = Exposure.INTERNAL.value
    tags: list = dc.field(default_factory=list)
    enabled: bool = True
    created_at: str = dc.field(default_factory=lambda: iso(utcnow()))


@dc.dataclass
class Policy:
    id: str
    tenant_id: str
    name: str = "padrao"
    authorized_networks: list = dc.field(default_factory=list)
    exclusions: list = dc.field(default_factory=list)   # cidr, host ou host:porta
    ports: list = dc.field(default_factory=lambda: list(DEFAULT_PORTS))
    scan_window: dict | None = None                     # {"weekdays":[0-6],"start":"22:00","end":"05:00","tz":"-03:00"}
    intensity: dict = dc.field(default_factory=lambda: {
        "max_hosts": 64, "port_rate": 100, "burst": 20,
        "timeout_s": 1.5, "max_checks": 2000,
    })
    credentialed: bool = False
    credential_ref: str | None = None                   # env:NOME ou file:/caminho
    allow_http_probe: bool = True
    allow_tls_probe: bool = True
    allow_snmp_probe: bool = False
    created_at: str = dc.field(default_factory=lambda: iso(utcnow()))


@dc.dataclass
class TlsInfo:
    subject_cn: str = ""
    issuer_cn: str = ""
    not_before: str = ""
    not_after: str = ""
    sig_alg: str = ""
    key_type: str = ""
    key_bits: int = 0
    san: list = dc.field(default_factory=list)
    self_signed: bool = False
    protocols: list = dc.field(default_factory=list)
    legacy_protocols: list = dc.field(default_factory=list)
    sha256: str = ""


@dc.dataclass
class HttpInfo:
    status: int = 0
    server: str = ""
    headers: dict = dc.field(default_factory=dict)


@dc.dataclass
class ServiceInfo:
    host: str = ""
    port: int = 0
    service: str = "unknown"
    product: str = ""
    version: str = ""
    cpe: str = ""
    banner: str = ""
    tls: TlsInfo | None = None
    http: HttpInfo | None = None