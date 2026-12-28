# ori_discover/executor.py
"""Executor do plano de implantação.

Regras invioláveis:
- execução real só com token de aprovação igual ao plan_hash;
- execução real só com ORI_DISCOVER_ALLOW_REAL_APPLY=1 no ambiente do servidor;
- manifesto assinado verificado antes de qualquer comando;
- comandos montados em lista (sem shell) e com valores validados;
- credenciais apenas por referência; nenhum segredo vai para argv, plano ou auditoria.
"""
from __future__ import annotations

import hashlib
import hmac
import ipaddress
import os
import re
import subprocess
from dataclasses import asdict, dataclass, field

from .config import DiscoveryConfig
from .models import utcnow
from .planner import (METHOD_AGENT_SSH, METHOD_AGENT_WINRM, METHOD_AGENTLESS_SNMP,
                      METHOD_MANUAL, METHOD_SYSLOG, DeploymentAction, DeploymentPlan)
from .signing import (ENV_MANIFEST_KEY, VERSION_RE, ManifestError, load_manifest,
                      verify_artifact, verify_signature)

ENV_ALLOW_REAL = "ORI_DISCOVER_ALLOW_REAL_APPLY"
CRED_REF_RE = re.compile(r"^[A-Z][A-Z0-9_]{2,63}$")
ACCOUNT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9._-]{0,31}$")
EXEC_TIMEOUT_S = 180


class DeploymentError(RuntimeError):
    pass


class ApprovalError(DeploymentError):
    pass


class SignatureError(DeploymentError):
    pass


class CredentialError(DeploymentError):
    pass


@dataclass
class ActionOutcome:
    asset_id: str
    ip: str
    method: str
    status: str
    detail: str = ""
    command: str = ""


@dataclass
class DeploymentReport:
    plan_id: str
    tenant_id: str
    committed: bool
    started: str
    finished: str = ""
    outcomes: list = field(default_factory=list)

    def summary(self) -> dict:
        counts = {}
        for outcome in self.outcomes:
            counts[outcome.status] = counts.get(outcome.status, 0) + 1
        return counts

    def to_dict(self) -> dict:
        return {
            "plan_id": self.plan_id, "tenant_id": self.tenant_id,
            "committed": self.committed, "started": self.started,
            "finished": self.finished, "summary": self.summary(),
            "outcomes": [asdict(outcome) for outcome in self.outcomes],
        }


def _default_runner(argv, timeout: int = EXEC_TIMEOUT_S):
    try:
        proc = subprocess.run(argv, capture_output=True, text=True, timeout=timeout,
                              shell=False, check=False)
        return proc.returncode, (proc.stdout or "")[-2000:], (proc.stderr or "")[-2000:]
    except FileNotFoundError:
        return 127, "", f"executável ausente: {argv[0]}"
    except subprocess.TimeoutExpired:
        return 124, "", "tempo esgotado na execução do instalador"
    except OSError as exc:
        return 126, "", f"falha ao iniciar o processo: {exc}"


class DeploymentExecutor:
    def __init__(self, config: DiscoveryConfig, audit, *, env=None, runner=None, installer_dir=None):
        self.config = config
        self.audit = audit
        self.env = dict(os.environ if env is None else env)
        self.runner = runner or _default_runner
        self.installer_dir = installer_dir or config.installer_dir

    # ------------------------------------------------------------------ #
    def apply(self, plan: DeploymentPlan, approval_token: str, *, commit: bool = False) -> DeploymentReport:
        token = (approval_token or "").strip().lower()
        expected = plan.approval_token()
        if not token or not hmac.compare_digest(token, expected):
            self.audit.event("deploy.approval_denied", result="denied", payload={
                "plan_id": plan.plan_id, "reason": "token de aprovação divergente do hash do plano"})
            raise ApprovalError("token de aprovação inválido: informe exatamente o approval_token do plano revisado")

        if commit and str(self.env.get(ENV_ALLOW_REAL, "")).strip() not in ("1", "true", "TRUE", "sim"):
            self.audit.event("deploy.real_apply_blocked", result="denied", payload={
                "plan_id": plan.plan_id, "reason": f"{ENV_ALLOW_REAL} não definido"})
            raise DeploymentError(
                f"execução real bloqueada: defina {ENV_ALLOW_REAL}=1 no ambiente do servidor ORI após revisão humana")

        manifest = None
        if commit:
            try:
                manifest = load_manifest(self.installer_dir)
                verify_signature(manifest, self.env.get(ENV_MANIFEST_KEY, ""))
            except ManifestError as exc:
                self.audit.event("deploy.manifest_rejected", result="denied",
                                 payload={"plan_id": plan.plan_id, "reason": str(exc)})
                raise SignatureError(str(exc)) from exc

        report = DeploymentReport(plan_id=plan.plan_id, tenant_id=plan.tenant_id,
                                  committed=bool(commit), started=utcnow())
        self.audit.event("deploy.started", payload={
            "plan_id": plan.plan_id, "commit": bool(commit), "actions": len(plan.actions),
            "dry_run_plan": bool(plan.dry_run)})

        for action in plan.actions:
            outcome = self._apply_action(action, manifest, bool(commit))
            report.outcomes.append(outcome)

        report.finished = utcnow()
        self.audit.event("deploy.finished", payload={"plan_id": plan.plan_id, "summary": report.summary()})
        return report

    # ------------------------------------------------------------------ #
    def _apply_action(self, action: DeploymentAction, manifest, commit: bool) -> ActionOutcome:
        base = {"asset_id": action.asset_id, "method": action.method, "channel": action.channel}
        if action.blocked:
            self.audit.event("deploy.action_blocked", target=action.ip, result="blocked",
                             payload={**base, "blockers": list(action.blockers)})
            return ActionOutcome(action.asset_id, action.ip, action.method, "blocked",
                                 "; ".join(action.blockers))
        if action.method == METHOD_MANUAL:
            self.audit.event("deploy.action_manual", target=action.ip, result="manual", payload=base)
            return ActionOutcome(action.asset_id, action.ip, action.method, "manual_required", action.rationale)
        if not commit:
            self.audit.event("deploy.action_dry_run", target=action.ip, payload=base)
            return ActionOutcome(action.asset_id, action.ip, action.method, "dry_run",
                                 "simulação: comando não executado", action.command_preview)
        try:
            argv = self._build_argv(action, manifest)
        except (DeploymentError, ManifestError) as exc:
            self.audit.event("deploy.action_refused", target=action.ip, result="denied",
                             payload={**base, "reason": str(exc)})
            return ActionOutcome(action.asset_id, action.ip, action.method, "failed", str(exc))
        self.audit.event("deploy.action_started", target=action.ip, payload={**base, "argv0": argv[0]})
        returncode, stdout, stderr = self.runner(argv, EXEC_TIMEOUT_S)
        status = "installed" if returncode == 0 else "failed"
        detail = ((stdout or "") + ("\n" + stderr if stderr else "")).strip()[:600]
        self.audit.event("deploy.action_finished", target=action.ip,
                         result="ok" if returncode == 0 else "error",
                         payload={**base, "returncode": returncode, "detail": detail})
        return ActionOutcome(action.asset_id, action.ip, action.method, status, detail, " ".join(argv))

    # ------------------------------------------------------------------ #
    def _build_argv(self, action: DeploymentAction, manifest) -> list:
        try:
            addr = ipaddress.ip_address(str(action.ip))
        except ValueError as exc:
            raise DeploymentError(f"IP inválido no plano: {action.ip!r}") from exc
        if addr.version != 4:
            raise DeploymentError("somente IPv4 é suportado nesta versão")
        if action.method not in (METHOD_AGENT_SSH, METHOD_AGENT_WINRM, METHOD_AGENTLESS_SNMP, METHOD_SYSLOG):
            raise DeploymentError(f"método não permitido: {action.method}")

        ref = action.credential_ref or {}
        if ref.get("kind") != "env" or not CRED_REF_RE.match(str(ref.get("name", ""))):
            raise CredentialError("ação sem referência de credencial válida (kind=env, nome em maiúsculas)")
        name = str(ref["name"])

        if action.method in (METHOD_AGENT_SSH, METHOD_AGENT_WINRM):
            if manifest is None:
                raise DeploymentError("manifesto assinado não carregado")
            version = manifest.version
            if not VERSION_RE.match(version):
                raise DeploymentError("versão inválida no manifesto")
            digest = verify_artifact(self.installer_dir, manifest, version, action.channel)
        else:
            version, digest = "", ""

        if action.method == METHOD_AGENT_SSH:
            key_path = self.env.get(f"{name}_KEY_PATH", "")
            if not key_path or not os.path.isfile(key_path):
                raise CredentialError(f"chave SSH ausente: variável {name}_KEY_PATH não aponta para arquivo legível")
            account = self.env.get(f"{name}_ACCOUNT", "ori-deploy")
            if not ACCOUNT_RE.match(account):
                raise CredentialError("conta de serviço inválida para SSH")
            known_hosts = self.config.known_hosts
            if not known_hosts or not os.path.isfile(known_hosts):
                raise CredentialError("arquivo known_hosts do ORI ausente: verifique a configuração antes da implantação")
            remote = ["sudo", "-n", "/usr/lib/ori/ori-agent-installer", "--version", version,
                      "--sha256", digest, "--non-interactive"]
            return ["ssh", "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=yes",
                    "-o", f"UserKnownHostsFile={known_hosts}", "-o", "ConnectTimeout=10",
                    "-i", key_path, "-l", account, str(addr)] + remote

        if action.method == METHOD_AGENT_WINRM:
            if name not in self.env:
                raise CredentialError(f"credencial ausente no ambiente: {name}")
            return ["ori-agent-deploy-winrm", "--host", str(addr), "--version", version,
                    "--sha256", digest, "--credential-ref", f"env:{name}", "--non-interactive"]

        if name not in self.env:
            raise CredentialError(f"credencial ausente no ambiente: {name}")
        return ["ori-agentless-collector", "--target", str(addr), "--profile", "discovery-only",
                "--credential-ref", f"env:{name}", "--non-interactive"]