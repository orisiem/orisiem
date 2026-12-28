# ori_discover/planner.py
"""Planejador de implantação (dry-run por padrão)."""
from __future__ import annotations

import hashlib
import ipaddress
from dataclasses import asdict, dataclass, field, fields

from . import __version__
from .config import DiscoveryConfig
from .models import Asset, canonical_json, utcnow

METHOD_AGENT_SSH = "ori_agent_ssh"
METHOD_AGENT_WINRM = "ori_agent_winrm"
METHOD_AGENTLESS_SNMP = "agentless_snmp"
METHOD_SYSLOG = "syslog_push"
METHOD_MANUAL = "manual"

CRED_SSH = "ORI_AGENT_DEPLOY_SSH"
CRED_WINRM = "ORI_AGENT_DEPLOY_WINRM"
CRED_NETWORK = "ORI_AGENT_DEPLOY_NETWORK"

STATE_CHANGING = (METHOD_AGENT_SSH, METHOD_AGENT_WINRM, METHOD_AGENTLESS_SNMP, METHOD_SYSLOG)
MIN_OS_CONFIDENCE = 0.50


def _ip_sort_key(ip: str):
    try:
        return int(ipaddress.ip_address(str(ip)))
    except ValueError:
        return 0


@dataclass
class DeploymentAction:
    asset_id: str
    ip: str
    hostname: str = ""
    method: str = METHOD_MANUAL
    channel: str = ""
    credential_ref: dict = field(default_factory=dict)
    rationale: str = ""
    risk: str = "medio"
    requires_approval: bool = True
    blocked: bool = False
    blockers: list = field(default_factory=list)
    command_preview: str = ""

    def _stable_view(self) -> dict:
        return {
            "asset_id": self.asset_id, "ip": self.ip, "method": self.method,
            "channel": self.channel, "credential_ref": dict(self.credential_ref),
            "risk": self.risk, "blocked": bool(self.blocked),
            "blockers": sorted(self.blockers),
        }

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class DeploymentPlan:
    tenant_id: str = ""
    ori_version: str = __version__
    created_at: str = ""
    dry_run: bool = True
    actions: list = field(default_factory=list)
    notes: list = field(default_factory=list)

    def _stable_body(self) -> dict:
        return {
            "tenant_id": self.tenant_id,
            "ori_version": self.ori_version,
            "dry_run": bool(self.dry_run),
            "actions": [action._stable_view() for action in self.actions],
        }

    def plan_hash(self) -> str:
        return hashlib.sha256(canonical_json(self._stable_body()).encode("utf-8")).hexdigest()

    @property
    def plan_id(self) -> str:
        return "plan-" + self.plan_hash()[:12]

    def approval_token(self) -> str:
        return self.plan_hash()

    def to_dict(self) -> dict:
        return {
            "plan_id": self.plan_id,
            "tenant_id": self.tenant_id,
            "ori_version": self.ori_version,
            "created_at": self.created_at,
            "dry_run": bool(self.dry_run),
            "plan_hash": self.plan_hash(),
            "approval_token": self.approval_token(),
            "actions": [action.to_dict() for action in self.actions],
            "notes": list(self.notes),
        }

    @classmethod
    def from_dict(cls, data: dict) -> "DeploymentPlan":
        if not isinstance(data, dict):
            raise ValueError("plano inválido: esperado objeto JSON")
        allowed = {item.name for item in fields(DeploymentAction)}
        actions = []
        for raw in data.get("actions", []) or []:
            if not isinstance(raw, dict):
                continue
            actions.append(DeploymentAction(**{k: v for k, v in raw.items() if k in allowed}))
        return cls(
            tenant_id=str(data.get("tenant_id", "")),
            ori_version=str(data.get("ori_version", __version__)),
            created_at=str(data.get("created_at", "")),
            dry_run=bool(data.get("dry_run", True)),
            actions=actions,
            notes=list(data.get("notes", []) or []),
        )


class DeploymentPlanner:
    """Sugere o método de implantação por ativo e gera o plano em dry-run."""

    def __init__(self, config: DiscoveryConfig, *, agent_version: str = __version__):
        self.config = config
        self.agent_version = agent_version

    def plan(self, assets) -> DeploymentPlan:
        ordered = sorted(assets or [], key=lambda asset: _ip_sort_key(asset.ip))
        actions = [self._decide(asset) for asset in ordered]
        notes = [
            "Plano gerado em DRY-RUN: nenhuma ação é executada sem aprovação humana explícita.",
            "Credenciais são apenas referências (ambiente/cofre); valores nunca entram no plano.",
            "Execução real exige o token de aprovação (approval_token) e as travas de ambiente do executor.",
            "Somente o instalador assinado do ORI AGENT pode ser executado remotamente.",
        ]
        return DeploymentPlan(
            tenant_id=self.config.tenant_id, ori_version=self.agent_version,
            created_at=utcnow(), dry_run=True, actions=actions, notes=notes,
        )

    # ------------------------------------------------------------------ #
    def _decide(self, asset: Asset) -> DeploymentAction:
        ports = {service.port for service in asset.services}
        low_confidence = []
        if asset.os_confidence < MIN_OS_CONFIDENCE:
            low_confidence = [f"confiança de SO baixa ({asset.os_confidence:.2f} < "
                              f"{MIN_OS_CONFIDENCE:.2f}): confirmar identificação antes de instalar"]

        if asset.os_family == "windows" and ports & {5985, 5986}:
            return self._action(asset, METHOD_AGENT_WINRM, "windows-x64", CRED_WINRM,
                                "Host Windows com WinRM exposto: instalação remota do ORI AGENT via WinRM.",
                                "medio", low_confidence)
        if asset.os_family == "linux" and 22 in ports:
            return self._action(asset, METHOD_AGENT_SSH, "linux-x86_64", CRED_SSH,
                                "Host Linux com SSH exposto: instalação remota do ORI AGENT via SSH com chave dedicada.",
                                "medio", low_confidence)
        if asset.os_family == "network" or ports & {161, 23}:
            extra = " Há porta de syslog (514/601) exposta: avaliar também o envio de syslog." if ports & {514, 601} else ""
            return self._action(asset, METHOD_AGENTLESS_SNMP, "network-generic", CRED_NETWORK,
                                "Equipamento de rede ou serviço de gerência exposto: coleta agentless (SNMP/CLI somente leitura)." + extra,
                                "baixo", [])
        if asset.os_family == "windows":
            return self._action(asset, METHOD_MANUAL, "windows-x64", "",
                                "Host Windows sem WinRM (5985/5986) exposto: habilitar WinRM ou instalar manualmente o ORI AGENT.",
                                "alto", ["WinRM indisponível: habilitar WinRM ou executar o instalador assinado manualmente"])
        if asset.os_family == "linux":
            return self._action(asset, METHOD_MANUAL, "linux-x86_64", "",
                                "Host Linux sem SSH (22) exposto: liberar acesso administrativo restrito ou instalar manualmente.",
                                "alto", ["SSH indisponível: liberar acesso administrativo restrito ou instalar manualmente"])
        return self._action(asset, METHOD_MANUAL, "", "",
                            "Sistema operacional não identificado: revisar manualmente antes de qualquer implantação.",
                            "alto", ["SO não identificado com confiança suficiente"])

    def _action(self, asset: Asset, method: str, channel: str, credential: str,
                rationale: str, risk: str, blockers) -> DeploymentAction:
        blockers = list(blockers or [])
        blocked = bool(blockers)
        return DeploymentAction(
            asset_id=asset.asset_id, ip=asset.ip, hostname=asset.hostname, method=method,
            channel=channel,
            credential_ref={"kind": "env", "name": credential} if credential else {},
            rationale=rationale, risk=risk, requires_approval=True, blocked=blocked,
            blockers=blockers,
            command_preview="" if blocked else self._preview(method, asset, credential),
        )

    def _preview(self, method: str, asset: Asset, credential: str) -> str:
        if method == METHOD_AGENT_SSH:
            return ("ssh -o BatchMode=yes -o StrictHostKeyChecking=yes -o UserKnownHostsFile=<known_hosts ORI> "
                    f"-i <caminho da chave em {credential}_KEY_PATH> -l <conta de serviço> {asset.ip} "
                    f"sudo -n /usr/lib/ori/ori-agent-installer --version {self.agent_version} "
                    "--sha256 <digest do manifesto assinado> --non-interactive")
        if method == METHOD_AGENT_WINRM:
            return (f"ori-agent-deploy-winrm --host {asset.ip} --version {self.agent_version} "
                    f"--sha256 <digest do manifesto assinado> --credential-ref env:{credential} --non-interactive")
        if method == METHOD_AGENTLESS_SNMP:
            return (f"ori-agentless-collector --target {asset.ip} --profile discovery-only "
                    f"--credential-ref env:{credential} --non-interactive")
        return ""