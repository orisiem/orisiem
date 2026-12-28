# ori_discover/models.py
"""Modelo de inventário descoberto e utilitários canônicos."""
from __future__ import annotations

import hashlib
import json
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone

OS_FAMILIES = ("linux", "windows", "network", "unknown")


def utcnow() -> str:
    """Timestamp UTC em ISO-8601 com sufixo Z (segundo exato)."""
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def canonical_json(obj) -> str:
    """Serialização canônica: chaves ordenadas, sem espaços, UTF-8."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str)


def stable_asset_id(tenant_id: str, ip: str) -> str:
    """Identificador estável do ativo derivado de (tenant, IP)."""
    raw = f"{tenant_id}|{ip}".encode("utf-8")
    return "ori-" + hashlib.sha256(raw).hexdigest()[:16]


@dataclass(frozen=True)
class Service:
    """Serviço aberto observado em um ativo."""
    port: int
    protocol: str = "tcp"
    name: str = "desconhecido"
    banner: str = ""

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class Asset:
    """Ativo de inventário descoberto.

    Campos canônicos obrigatórios do ORI SIEM: host, IP, MAC (quando visível),
    SO estimado + confiança, serviços, domínio, primeira/última vez visto e tenant_id.
    """
    ip: str
    tenant_id: str
    hostname: str = ""
    mac: str = ""
    os_family: str = "unknown"
    os_confidence: float = 0.0
    services: list = field(default_factory=list)
    domain: str = ""
    first_seen: str = ""
    last_seen: str = ""
    evidence: list = field(default_factory=list)
    discovery_source: str = "active-scan"
    asset_id: str = ""

    def __post_init__(self) -> None:
        if not self.asset_id:
            self.asset_id = stable_asset_id(self.tenant_id, self.ip)
        if self.os_family not in OS_FAMILIES:
            self.os_family = "unknown"
        self.os_confidence = round(max(0.0, min(1.0, float(self.os_confidence))), 2)
        if not self.first_seen:
            self.first_seen = utcnow()
        if not self.last_seen:
            self.last_seen = self.first_seen

    def to_dict(self) -> dict:
        data = asdict(self)
        data["services"] = [s.to_dict() for s in sorted(self.services, key=lambda s: s.port)]
        data["evidence"] = list(self.evidence)
        return data