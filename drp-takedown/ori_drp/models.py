# ori_drp/models.py
"""Modelos de domínio do ORI DRP & TAKEDOWN (somente biblioteca padrão)."""
from __future__ import annotations

import json
from dataclasses import dataclass, fields as dc_fields
from datetime import datetime, timezone
from enum import Enum
from typing import Any, ClassVar, Mapping


def utcnow() -> str:
    """Timestamp ISO-8601 em UTC, com precisão de segundos."""
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


def parse_ts(value: str) -> datetime:
    """Converte timestamp ISO-8601 (com ou sem 'Z') em datetime UTC."""
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


def new_id(prefix: str) -> str:
    """Gera identificador curto, legível e único o suficiente por prefixo."""
    import uuid

    return f"{prefix}_{uuid.uuid4().hex[:12]}"


class FindingType(str, Enum):
    FAKE_PROFILE = "perfil_falso"
    PHISHING_SITE = "phishing"
    SIMILAR_DOMAIN = "dominio_similar"
    CREDENTIAL_LEAK = "vazamento_credencial"
    DARK_WEB_MENTION = "mencao_dark_web"
    BRAND_MISUSE = "uso_indevido_marca"
    FAKE_APP = "app_falso"
    MALICIOUS_AD = "anuncio_malicioso"


class Severity(str, Enum):
    CRITICAL = "critica"
    HIGH = "alta"
    MEDIUM = "media"
    LOW = "baixa"
    INFO = "informativa"


class Confidence(str, Enum):
    HIGH = "alta"
    MEDIUM = "media"
    LOW = "baixa"


class Criticality(str, Enum):
    HIGH = "alta"
    MEDIUM = "media"
    LOW = "baixa"


class AssetType(str, Enum):
    BRAND = "marca"
    OFFICIAL_DOMAIN = "dominio_oficial"
    OFFICIAL_PROFILE = "perfil_oficial"
    EXECUTIVE = "executivo"
    EMAIL_IDENTITY = "identidade_email"
    OFFICIAL_APP = "app_oficial"
    OTHER = "outro"


class PlatformType(str, Enum):
    REGISTRAR = "registrador"
    REGISTRY = "registro_tld"
    HOSTING = "hospedagem"
    CDN = "cdn"
    SOCIAL_NETWORK = "rede_social"
    SEARCH_ENGINE = "buscador"
    APP_STORE = "loja_apps"
    BLOCKLIST = "lista_bloqueio"
    CERT = "cert"
    DISPUTE_PROVIDER = "provedor_disputa"
    LAW_ENFORCEMENT = "autoridade"
    OTHER = "outro"


class ChannelKind(str, Enum):
    FORM = "formulario"
    EMAIL = "email"
    API = "api"
    PORTAL = "portal"


class CaseStatus(str, Enum):
    # Fluxo do caso de takedown
    TRIAGE = "triagem"
    AWAITING_APPROVAL = "aguardando_aprovacao"
    APPROVED = "aprovado"
    PACKAGED = "pacote_gerado"
    SUBMITTED = "solicitado"
    IN_REVIEW = "em_analise"
    REMOVED = "removido"
    REFUSED = "recusado"
    RECURRING = "reincidente"
    DISMISSED = "descartado"
    CLOSED = "encerrado"


class Origin(str, Enum):
    MONITORING = "monitoramento"
    HUNTING = "hunting"
    EXTERNAL_REPORT = "denuncia_externa"
    MANUAL = "manual"


class RowModel:
    """Mixin para (de)serializar dataclasses em linhas do SQLite."""

    json_fields: ClassVar[tuple[str, ...]] = ()
    enum_fields: ClassVar[dict[str, type[Enum]]] = {}
    bool_fields: ClassVar[tuple[str, ...]] = ()

    @classmethod
    def from_row(cls, row: Mapping[str, Any]) -> "RowModel":
        data = dict(row)
        for name in cls.json_fields:
            raw = data.get(name)
            if isinstance(raw, str):
                data[name] = json.loads(raw) if raw else None
        for name, enum_cls in cls.enum_fields.items():
            if data.get(name) is not None:
                data[name] = enum_cls(data[name])
        for name in cls.bool_fields:
            if data.get(name) is not None:
                data[name] = bool(data[name])
        known = {f.name for f in dc_fields(cls)}
        return cls(**{k: v for k, v in data.items() if k in known})

    def to_row(self) -> dict[str, Any]:
        out: dict[str, Any] = {}
        for f in dc_fields(self):
            value = getattr(self, f.name)
            if isinstance(value, Enum):
                value = value.value
            elif isinstance(value, (list, dict)):
                value = json.dumps(value, ensure_ascii=False)
            elif isinstance(value, bool):
                value = int(value)
            out[f.name] = value
        return out


@dataclass
class Tenant(RowModel):
    id: str
    name: str
    created_at: str


@dataclass
class ProtectedAsset(RowModel):
    id: str
    tenant_id: str
    asset_type: AssetType
    value: str
    label: str | None = None
    criticality: Criticality = Criticality.MEDIUM
    active: bool = True
    notes: str | None = None
    created_at: str = ""

    enum_fields = {"asset_type": AssetType, "criticality": Criticality}
    bool_fields = ("active",)


@dataclass
class Finding(RowModel):
    id: str
    tenant_id: str
    finding_type: FindingType
    title: str
    description: str | None = None
    source: str | None = None
    source_url: str | None = None
    asset_id: str | None = None
    severity: Severity = Severity.MEDIUM
    confidence: Confidence = Confidence.MEDIUM
    score: float = 0.0
    origin: Origin = Origin.MONITORING
    hunting_ref: dict[str, Any] | None = None
    indicators: list[str] | None = None
    personal_data: bool = False
    created_by: str | None = None
    created_at: str = ""
    notes: str | None = None

    enum_fields = {
        "finding_type": FindingType,
        "severity": Severity,
        "confidence": Confidence,
        "origin": Origin,
    }
    json_fields = ("indicators", "hunting_ref")
    bool_fields = ("personal_data",)


@dataclass
class EvidenceItem(RowModel):
    id: str
    tenant_id: str
    finding_id: str
    kind: str
    value: str | None = None
    sha256: str | None = None
    captured_at: str | None = None
    source_url: str | None = None
    contains_personal_data: bool = False
    description: str | None = None

    bool_fields = ("contains_personal_data",)


@dataclass
class Channel(RowModel):
    id: str
    platform_type: PlatformType
    platform_name: str
    channel_kind: ChannelKind
    contact: str
    policy_basis: str | None = None
    sla_first_response_hours: int = 24
    sla_resolution_hours: int = 72
    escalation_path: str | None = None
    official: bool = True
    notes: str | None = None

    enum_fields = {"platform_type": PlatformType, "channel_kind": ChannelKind}
    bool_fields = ("official",)


@dataclass
class TakedownCase(RowModel):
    id: str
    tenant_id: str
    finding_id: str
    status: CaseStatus = CaseStatus.TRIAGE
    channel_id: str | None = None
    priority: str | None = None
    origin: Origin = Origin.MANUAL
    hunting_ref: dict[str, Any] | None = None
    recurrence_of: str | None = None
    requested_by: str | None = None
    approved_by: str | None = None
    approved_at: str | None = None
    package_hash: str | None = None
    package_path: str | None = None
    submitted_at: str | None = None
    first_response_due: str | None = None
    resolution_due: str | None = None
    created_at: str = ""
    updated_at: str = ""
    closed_at: str | None = None
    notes: str | None = None

    enum_fields = {"status": CaseStatus, "origin": Origin}
    json_fields = ("hunting_ref",)


@dataclass
class CaseEvent(RowModel):
    id: str
    tenant_id: str
    case_id: str
    to_status: CaseStatus
    from_status: CaseStatus | None = None
    actor: str = ""
    reason: str | None = None
    created_at: str = ""

    enum_fields = {"to_status": CaseStatus, "from_status": CaseStatus}


@dataclass
class Approval(RowModel):
    id: str
    tenant_id: str
    case_id: str
    approver: str
    approver_role: str
    decision: str  # "aprovado" | "recusado"
    justification: str | None = None
    created_at: str = ""