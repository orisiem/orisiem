"""Modelo de dominio do ORI VULN REMEDIATION (somente biblioteca padrao)."""
from __future__ import annotations

import dataclasses as dc
import datetime as dt
import enum
import hashlib
import json
import uuid

UTC = dt.timezone.utc


def utcnow() -> dt.datetime:
    """Relogio unico do pacote (injetavel nos testes)."""
    return dt.datetime.now(UTC)


def iso(ts: dt.datetime) -> str:
    return ts.astimezone(UTC).isoformat(timespec="seconds")


def parse_iso(text: str) -> dt.datetime:
    ts = dt.datetime.fromisoformat(text)
    return ts if ts.tzinfo else ts.replace(tzinfo=UTC)


def new_id(prefix: str) -> str:
    return f"{prefix}_{uuid.uuid4().hex[:12]}"


def _default(o):
    if isinstance(o, enum.Enum):
        return o.value
    if isinstance(o, (dt.datetime, dt.date)):
        return o.isoformat()
    if dc.is_dataclass(o):
        return dc.asdict(o)
    raise TypeError(f"tipo nao serializavel: {type(o)!r}")


def dumps(obj) -> str:
    return json.dumps(obj, default=_default, ensure_ascii=False, sort_keys=True)


def stable_digest(obj) -> str:
    """Hash estavel do conteudo.

    Usado para travar o plano apos a aprovacao: se o plano mudar depois de
    aprovado, o digest deixa de casar e a execucao e recusada.
    """
    return hashlib.sha256(dumps(obj).encode("utf-8")).hexdigest()


# ------------------------------------------------------------------ enums
class Role(str, enum.Enum):
    VIEWER = "viewer"
    OPERATOR = "operator"
    APPROVER = "approver"
    ADMIN = "admin"


class RemediationKind(str, enum.Enum):
    PATCH = "patch"            # atualizacao de pacote ou do sistema operacional
    CONFIG = "config"          # correcao de configuracao
    MITIGATION = "mitigation"  # compensacao quando nao existe patch
    ACCEPT = "accept"          # risco aceito com justificativa e prazo


class PlanStatus(str, enum.Enum):
    DRAFT = "rascunho"
    PENDING = "aguardando_aprovacao"
    APPROVED = "aprovado"
    REJECTED = "rejeitado"
    EXECUTING = "executando"
    EXECUTED = "executado"
    PARTIAL = "parcial"
    FAILED = "falhou"
    ROLLED_BACK = "revertido"
    VERIFIED = "verificado"
    CANCELLED = "cancelado"


class StepStatus(str, enum.Enum):
    PENDING = "pendente"
    RUNNING = "executando"
    DONE = "concluido"
    FAILED = "falhou"
    SKIPPED = "ignorado"
    ROLLED_BACK = "revertido"


class Severity(str, enum.Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


#: Prazo maximo de correcao por severidade, em dias (mesma tabela do scanner).
SLA_DAYS = {
    Severity.CRITICAL: 7, Severity.HIGH: 15, Severity.MEDIUM: 30,
    Severity.LOW: 90, Severity.INFO: 180,
}

RISK_RANK = {
    Severity.CRITICAL: 4, Severity.HIGH: 3, Severity.MEDIUM: 2,
    Severity.LOW: 1, Severity.INFO: 0,
}

#: Ordem de execucao dos grupos: canario primeiro, producao por ultimo.
GROUP_ORDER = {"canario": 1, "piloto": 2, "producao": 3}


# ------------------------------------------------------------- dataclasses
@dc.dataclass
class FindingRef:
    """Projecao minima de um achado do ORI VULN SCANNER.

    O pacote nao reimplementa a deteccao: consome o achado como referencia e
    devolve o resultado da correcao para o ciclo de vida do scanner.
    """
    id: str
    tenant_id: str
    host: str
    port: int = 0
    check_id: str = ""
    title: str = ""
    severity: str = Severity.MEDIUM.value
    status: str = "aberto"
    product: str = ""
    version: str = ""
    cves: list = dc.field(default_factory=list)
    asset_id: str | None = None
    exposure: str = "internal"
    criticality: str = "medium"
    priority_tier: str = "P3"
    priority_score: float = 0.0
    remediation: str = ""

    @classmethod
    def from_scanner(cls, doc: dict) -> "FindingRef":
        """Converte um documento de achado do ori_vulnscan (dict) em FindingRef."""
        evidence = doc.get("evidence") or {}
        return cls(
            id=doc.get("id", ""),
            tenant_id=doc.get("tenant_id", ""),
            host=doc.get("host", ""),
            port=int(doc.get("port") or 0),
            check_id=doc.get("check_id", ""),
            title=doc.get("title", ""),
            severity=doc.get("severity", Severity.MEDIUM.value),
            status=doc.get("status", "aberto"),
            product=str(evidence.get("produto") or evidence.get("product") or ""),
            version=str(evidence.get("versao") or evidence.get("version") or ""),
            cves=list(doc.get("cves") or []),
            asset_id=doc.get("asset_id"),
            exposure=doc.get("exposure", "internal"),
            criticality=doc.get("criticality", "medium"),
            priority_tier=doc.get("priority_tier", "P3"),
            priority_score=float(doc.get("priority_score") or 0.0),
            remediation=doc.get("remediation", ""),
        )


@dc.dataclass
class FixOption:
    """Uma correcao disponivel no catalogo local para um produto/faixa de versao."""
    id: str
    product: str
    fixed_version: str
    os_family: str = "any"            # linux | windows | any
    intervals: list = dc.field(default_factory=list)   # [[min_incl, max_excl], ...]
    package: str = ""
    kind: str = RemediationKind.PATCH.value
    requires_reboot: bool = False
    pre_snapshot: bool = True
    rollback: dict = dc.field(default_factory=dict)
    cves: list = dc.field(default_factory=list)
    references: list = dc.field(default_factory=list)
    notes: str = ""
    enabled: bool = True


@dc.dataclass
class HostTarget:
    """Ativo gerenciavel, vinculado ao inventario do ORI."""
    host: str
    tenant_id: str
    asset_id: str | None = None
    os_family: str = "linux"
    package_manager: str = "apt"      # apt | dnf | yum | zypper | winget
    criticality: str = "medium"
    exposure: str = "internal"
    group: str = "producao"           # canario | piloto | producao
    maintenance_window: dict | None = None
    credential_ref: str | None = None
    enabled: bool = True


@dc.dataclass
class PlanStep:
    """Uma acao concreta em um host."""
    id: str
    host: str
    kind: str = RemediationKind.PATCH.value
    package: str = ""
    from_version: str = ""
    to_version: str = ""
    requires_reboot: bool = False
    snapshot_required: bool = True
    finding_ids: list = dc.field(default_factory=list)
    group: str = "producao"
    status: str = StepStatus.PENDING.value
    output: str = ""
    exit_code: int | None = None
    started_at: str | None = None
    finished_at: str | None = None
    snapshot_id: str | None = None


@dc.dataclass
class Plan:
    id: str
    tenant_id: str
    title: str = ""
    finding_ids: list = dc.field(default_factory=list)
    steps: list = dc.field(default_factory=list)
    status: str = PlanStatus.DRAFT.value
    created_by: str = ""
    created_at: str = dc.field(default_factory=lambda: iso(utcnow()))
    window: dict | None = None
    digest: str = ""
    approvals: list = dc.field(default_factory=list)
    canary_host: str | None = None
    risk: dict = dc.field(default_factory=dict)
    notes: str = ""
    executed_at: str | None = None
    verified_at: str | None = None


@dc.dataclass
class Approval:
    id: str
    plan_id: str
    tenant_id: str
    actor: str
    role: str
    decision: str = "aprovado"        # aprovado | rejeitado
    comment: str = ""
    plan_digest: str = ""
    at: str = dc.field(default_factory=lambda: iso(utcnow()))


@dc.dataclass
class StepResult:
    step_id: str
    host: str
    status: str = StepStatus.PENDING.value
    exit_code: int | None = None
    output: str = ""
    started_at: str = ""
    finished_at: str = ""
    snapshot_id: str | None = None
    error: str = ""


@dc.dataclass
class Execution:
    id: str
    plan_id: str
    tenant_id: str
    actor: str
    mode: str = "simulacao"           # simulacao | real
    status: str = ""
    started_at: str = ""
    finished_at: str = ""
    results: list = dc.field(default_factory=list)
    aborted_reason: str = ""


@dc.dataclass
class Verification:
    """Resultado do re-teste: nada e dado como resolvido por declaracao."""
    id: str
    plan_id: str
    tenant_id: str
    at: str = ""
    actor: str = ""
    scan_id: str = ""
    confirmed: bool = False
    still_present: list = dc.field(default_factory=list)
    reopened: list = dc.field(default_factory=list)
    note: str = ""


@dc.dataclass
class Mitigation:
    """Compensacao aplicada quando nao ha patch disponivel."""
    id: str
    tenant_id: str
    finding_ids: list = dc.field(default_factory=list)
    host: str = ""
    description: str = ""
    controls: list = dc.field(default_factory=list)
    justification: str = ""
    expires_at: str = ""
    approved_by: str = ""
    status: str = "proposta"          # proposta | aprovada | expirada | encerrada
    created_at: str = dc.field(default_factory=lambda: iso(utcnow()))