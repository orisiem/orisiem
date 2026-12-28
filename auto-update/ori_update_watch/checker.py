"""Orquestrador da verificacao (somente leitura / dry-run)."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable

from . import semver
from .components import ReleaseManifest, compare_components, read_installed_versions
from .health import evaluate_health
from .impact import analyze_impact
from .models import (
    Finding,
    KIND_FALHA,
    KIND_NEW_COMPONENT,
    KIND_OUTDATED,
    KIND_SECURITY,
)
from .planner import Plan, build_plan
from .status import build_status
from .versioning import read_version
from .vulns import cross_findings, load_findings, load_known_issues


@dataclass
class CheckResult:
    generated_at: str
    current_version: str
    available_version: str
    changelog_url: str
    system_state: object
    components: list
    health: object
    findings: list[Finding] = field(default_factory=list)
    plan: Plan | None = None

    def to_dict(self) -> dict:
        return {
            "generated_at": self.generated_at,
            "current_version": self.current_version,
            "available_version": self.available_version,
            "changelog_url": self.changelog_url,
            "findings": [f.to_dict() for f in self.findings],
            "components": [c.to_dict() for c in self.components],
            "plan": self.plan.to_dict() if self.plan else None,
            "impact": self.plan.impact if self.plan else None,
        }

    def to_status(self, config) -> dict:
        return build_status(
            current_version=self.current_version,
            available_version=self.available_version,
            findings=self.findings,
            generated_at=self.generated_at,
            changelog_url=config.changelog_url or self.changelog_url,
            tenant_id=config.tenant_id,
            last_check=self.generated_at,
        )


class Checker:
    def __init__(
        self,
        config,
        inspector,
        health_probes,
        audit,
        clock: Callable[[], datetime] | None = None,
    ) -> None:
        self.config = config
        self.inspector = inspector
        self.health_probes = health_probes
        self.audit = audit
        self.clock = clock or (lambda: datetime.now(timezone.utc))

    def _now(self) -> str:
        return self.clock().isoformat()

    def _manifest(self) -> ReleaseManifest:
        path = Path(self.config.release_manifest)
        if path.exists():
            return ReleaseManifest.load(path)
        return ReleaseManifest(release="0.0.0")

    def _system_findings(self, state) -> list[Finding]:
        findings: list[Finding] = []

        for pkg in state.security_packages:
            findings.append(
                Finding(
                    id=f"SEC-{pkg.name}",
                    kind=KIND_SECURITY,
                    severity="critical",
                    component="sistema",
                    description=(
                        f"Pacote de seguranca {pkg.name} {pkg.current} -> {pkg.candidate}"
                    ),
                    fix_available=True,
                    recommended_action=f"Atualizar o pacote {pkg.name}",
                    source="apt",
                    payload={"packages": [{"name": pkg.name, "current": pkg.current}]},
                )
            )

        if state.kernel_pending:
            kernels = state.kernel_packages
            findings.append(
                Finding(
                    id="SEC-KERNEL",
                    kind=KIND_SECURITY,
                    severity="high",
                    component="kernel",
                    description="Kernel novo pendente: " + ", ".join(p.name for p in kernels),
                    fix_available=True,
                    recommended_action="Aplicar a atualizacao do kernel e agendar reinicio",
                    source="apt",
                    payload={
                        "packages": [{"name": p.name, "current": p.current} for p in kernels]
                    },
                )
            )

        if state.reboot_required:
            findings.append(
                Finding(
                    id="HOST-REBOOT",
                    kind=KIND_FALHA,
                    severity="high",
                    component="host",
                    description=f"Reinicio pendente: {state.reboot_reason or 'kernel atualizado'}",
                    fix_available=True,
                    recommended_action="Agendar reinicio controlado na janela de manutencao",
                    source="host",
                    payload={"manual": True},
                )
            )

        regular = state.regular_packages
        if regular:
            findings.append(
                Finding(
                    id="PKG-REGULAR",
                    kind=KIND_OUTDATED,
                    severity="low",
                    component="sistema",
                    description=f"{len(regular)} pacotes comuns com atualizacao disponivel",
                    fix_available=True,
                    recommended_action="Atualizar os pacotes comuns na janela de manutencao",
                    source="apt",
                    payload={
                        "packages": [{"name": p.name, "current": p.current} for p in regular]
                    },
                )
            )

        return findings

    def _component_findings(self, components) -> list[Finding]:
        findings: list[Finding] = []
        for state in components:
            if state.status == "ausente":
                findings.append(
                    Finding(
                        id=f"CMP-{state.name}",
                        kind=KIND_NEW_COMPONENT,
                        severity="medium",
                        component=state.name,
                        description=f"Componente {state.name} ausente (alvo {state.target})",
                        fix_available=True,
                        recommended_action=(
                            f"Implantar o componente {state.name} na versao {state.target}"
                        ),
                        source="manifest",
                        payload={
                            "component": state.name,
                            "target_version": state.target,
                            "deploy": True,
                            "level": "minor",
                        },
                    )
                )
            elif state.status == "desatualizado":
                try:
                    level = semver.diff_level(state.installed, state.target)
                except ValueError:
                    level = "patch"
                severity = {"major": "critical", "minor": "medium", "patch": "low"}.get(
                    level, "low"
                )
                findings.append(
                    Finding(
                        id=f"CMP-{state.name}",
                        kind=KIND_OUTDATED,
                        severity=severity,
                        component=state.name,
                        description=(
                            f"{state.name} {state.installed} -> {state.target} ({level})"
                        ),
                        fix_available=True,
                        recommended_action=(
                            f"Atualizar o componente {state.name} para {state.target}"
                        ),
                        source="manifest",
                        payload={
                            "component": state.name,
                            "target_version": state.target,
                            "deploy": True,
                            "level": level,
                        },
                    )
                )
        return findings

    def run(self) -> CheckResult:
        now = self._now()
        state = self.inspector.inspect()
        manifest = self._manifest()
        installed = read_installed_versions(self.config)
        components = compare_components(installed, manifest)
        snapshot = self.health_probes.collect()
        current_version = read_version(self.config.version_file)
        available_version = manifest.release

        findings: list[Finding] = []
        findings.extend(self._system_findings(state))
        findings.extend(self._component_findings(components))
        findings.extend(evaluate_health(snapshot, self.config.thresholds))
        findings.extend(
            cross_findings(
                components,
                load_findings(self.config.findings),
                load_known_issues(self.config.known_issues),
            )
        )

        baseline = [
            f.id for f in findings if f.kind == "sobrecarga" and f.severity == "critical"
        ]
        plan = build_plan(
            findings,
            baseline_critical_ids=baseline,
            direction="upgrade",
            target_version=available_version,
        )
        plan.impact = analyze_impact(
            self.config,
            available_version,
            current_version=current_version,
            installed_versions=installed,
            findings=findings,
            plan_items=plan.items,
            reboot_required=state.reboot_required,
        )

        self.audit.append(
            "check.completed",
            {
                "tenant_id": self.config.tenant_id,
                "current_version": current_version,
                "available_version": available_version,
                "findings": len(findings),
                "security_packages": len(state.security_packages),
                "kernel_pending": state.kernel_pending,
                "components_total": len(components),
                "components_outdated": sum(
                    1 for c in components if c.status == "desatualizado"
                ),
                "risk": plan.risk,
                "impact_risk": (plan.impact or {}).get("risk", {}).get("level", ""),
            },
        )

        return CheckResult(
            generated_at=now,
            current_version=current_version,
            available_version=available_version,
            changelog_url=manifest.changelog,
            system_state=state,
            components=components,
            health=snapshot,
            findings=findings,
            plan=plan,
        )