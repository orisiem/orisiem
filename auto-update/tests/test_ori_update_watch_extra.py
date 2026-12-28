"""Testes adicionais: downgrade, analise de impacto, relatorio final,
versao em producao e rollback automatico por check critico.

Nenhuma rede real: transportes falsos e dados sinteticos.
"""

from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from ori_update_watch.applier import Applier, ApprovalRequired
from ori_update_watch.audit import AuditChain
from ori_update_watch.components import ALL_COMPONENTS, CORE, MODULE_NAMES
from ori_update_watch.config import Config
from ori_update_watch.downgrade import build_downgrade_plan
from ori_update_watch.health import HealthSnapshot
from ori_update_watch.impact import analyze_impact, render_impact_text
from ori_update_watch.models import Finding
from ori_update_watch.planner import build_plan
from ori_update_watch.production import (
    ProductionRelease,
    read_production_release,
    write_production_release,
)
from ori_update_watch.releases import (
    DowngradeBlocked,
    ReleaseHistory,
    UnknownRelease,
)
from ori_update_watch.report import ModuleCheck, build_report, render_markdown


# --------------------------------------------------------------------------
# Dublês e dados sinteticos
# --------------------------------------------------------------------------

def install_versions(root: Path, version: str) -> None:
    (root / "core").mkdir(parents=True, exist_ok=True)
    (root / "core" / "VERSION").write_text(version + "\n", encoding="utf-8")
    for name in MODULE_NAMES:
        d = root / "modulos" / name
        d.mkdir(parents=True, exist_ok=True)
        (d / "VERSION").write_text(version + "\n", encoding="utf-8")
    (root / "VERSION").write_text(version + "\n", encoding="utf-8")


def write_release(
    root: Path,
    version: str,
    *,
    migrations=None,
    integration=None,
    changelog: str = "",
) -> Path:
    d = root / "releases" / version
    d.mkdir(parents=True, exist_ok=True)
    components = [{"name": CORE, "version": version, "kind": "core"}]
    for name in MODULE_NAMES:
        components.append({"name": name, "version": version, "kind": "module"})
    data = {
        "schema": "ori.release.manifest/v1",
        "release": version,
        "released_at": "2026-12-20",
        "changelog": changelog or f"https://console.ori.internal/changelog#{version}",
        "components": components,
        "migrations": migrations or [],
        "integration_changes": integration or {"endpoints": [], "webhooks": []},
    }
    path = d / "release-manifest.json"
    path.write_text(json.dumps(data), encoding="utf-8")
    return path


class FakeExecutor:
    def __init__(self, root, fail_on=None, wrong_version_on=None):
        self.root = Path(root)
        self.fail_on = fail_on
        self.wrong_version_on = wrong_version_on
        self.calls: list[tuple] = []

    def upgrade_packages(self, names):
        self.calls.append(("upgrade", tuple(names)))

    def deploy_component(self, name, target_version):
        self.calls.append(("deploy", name, target_version))
        if self.fail_on == name:
            raise RuntimeError(f"falha simulada no componente {name}")
        base = self.root / ("core" if name == CORE else "modulos") / name
        base.mkdir(parents=True, exist_ok=True)
        written = "9.9.9" if self.wrong_version_on == name else target_version
        (base / "VERSION").write_text(written + "\n", encoding="utf-8")
        (base / "artefato-novo.txt").write_text("novo", encoding="utf-8")

    def rollback_packages(self, packages):
        self.calls.append(("rollback_packages", tuple(packages)))

    def run_smoke(self):
        self.calls.append(("smoke",))


class HealthyProbes:
    def collect(self):
        return HealthSnapshot(
            cpu_percent=10.0,
            mem_percent=15.0,
            disk_percent=20.0,
            ingest_queue=1,
            pipeline_latency_ms=10.0,
            eps=300.0,
            quarantine_events=0,
            services_total=2,
            services_inactive=[],
            runtime_available=True,
        )


# --------------------------------------------------------------------------
# Downgrade
# --------------------------------------------------------------------------

class TestDowngrade(unittest.TestCase):
    def _setup(self, migrations=None):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        cfg = Config.default(root)
        cfg.tenant_id = "tenant-teste"
        write_release(root, "1.1.0", changelog="Retencao por tenant")
        write_release(
            root,
            "1.2.0",
            migrations=migrations if migrations is not None else [],
            changelog="Novo correlator temporal",
        )
        install_versions(root, "1.2.0")
        (root / "CHANGELOG.md").write_text("# Changelog\n", encoding="utf-8")
        return root, cfg

    def test_downgrade_plan_lists_reverted_items(self):
        root, cfg = self._setup()
        plan = build_downgrade_plan(cfg, "1.1.0")

        self.assertEqual(plan.direction, "downgrade")
        self.assertEqual(plan.target_version, "1.1.0")
        self.assertIsNone(plan.bump)
        self.assertEqual(plan.risk, "alto")

        deploy_items = [i for i in plan.items if i.executable]
        self.assertEqual(len(deploy_items), 23)
        self.assertTrue(all(i.kind == "downgrade" for i in deploy_items))
        self.assertTrue(any(i.kind == "revertido" for i in plan.items))
        self.assertTrue(
            any(i.kind == "revertido" and "1.2.0" in i.description for i in plan.items)
        )

    def test_downgrade_blocked_by_irreversible_migration(self):
        root, cfg = self._setup(
            migrations=[
                {
                    "id": "MIG-004",
                    "irreversible": True,
                    "description": "Reescrita do indice de eventos em formato colunar v2",
                }
            ]
        )
        with self.assertRaises(DowngradeBlocked) as ctx:
            build_downgrade_plan(cfg, "1.1.0")
        message = str(ctx.exception)
        self.assertIn("bloqueado", message)
        self.assertIn("MIG-004", message)
        self.assertIn("Reescrita do indice de eventos", message)

    def test_downgrade_allowed_with_reversible_migration(self):
        root, cfg = self._setup(
            migrations=[
                {
                    "id": "MIG-003",
                    "irreversible": False,
                    "description": "Adiciona coluna opcional",
                }
            ]
        )
        plan = build_downgrade_plan(cfg, "1.1.0")
        self.assertGreater(len(plan.items), 0)

    def test_unknown_release_rejected(self):
        root, cfg = self._setup()
        with self.assertRaises(UnknownRelease):
            build_downgrade_plan(cfg, "0.9.9")

    def test_downgrade_requires_approval(self):
        root, cfg = self._setup()
        audit = AuditChain(cfg.audit_path, tenant_id=cfg.tenant_id)
        applier = Applier(
            cfg, audit, FakeExecutor(root), health_collector=HealthyProbes().collect
        )
        with self.assertRaises(ApprovalRequired):
            applier.downgrade("1.1.0", approver="")

    def test_downgrade_apply_updates_version_report_and_production(self):
        root, cfg = self._setup()
        audit = AuditChain(cfg.audit_path, tenant_id=cfg.tenant_id)
        executor = FakeExecutor(root)
        applier = Applier(
            cfg, audit, executor, health_collector=HealthyProbes().collect
        )
        write_production_release(
            cfg.production_release_path,
            ProductionRelease(
                version="1.2.0",
                installed_at="2026-12-20T03:00:00+00:00",
                tenant_id=cfg.tenant_id,
            ),
        )

        result = applier.downgrade("1.1.0", approver="analista")

        self.assertEqual(result.status, "aplicado")
        self.assertEqual(result.direction, "downgrade")
        self.assertEqual(result.new_version, "1.1.0")
        self.assertEqual(result.verdict, "sucesso total")
        self.assertEqual((root / "VERSION").read_text(encoding="utf-8").strip(), "1.1.0")
        self.assertEqual(
            (root / "modulos" / "correlator" / "VERSION").read_text(encoding="utf-8").strip(),
            "1.1.0",
        )
        changelog = (root / "CHANGELOG.md").read_text(encoding="utf-8")
        self.assertIn("Revertido", changelog)
        self.assertTrue(audit.verify())

        report = json.loads(cfg.report_json_path.read_text(encoding="utf-8"))
        self.assertEqual(report["operation"], "downgrade")
        self.assertEqual(report["checks_total"], 23)
        self.assertEqual(report["verdict"], "sucesso total")
        self.assertTrue(cfg.report_md_path.exists())

        production = read_production_release(cfg.production_release_path)
        self.assertEqual(production.version, "1.1.0")
        self.assertEqual(production.previous_version, "1.2.0")
        self.assertEqual(production.operation, "downgrade")


# --------------------------------------------------------------------------
# Analise de impacto
# --------------------------------------------------------------------------

class TestImpact(unittest.TestCase):
    def _setup(self, irreversible: bool = False):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        cfg = Config.default(root)
        cfg.tenant_id = "tenant-teste"
        write_release(root, "1.1.0")
        write_release(
            root,
            "1.2.0",
            migrations=[
                {
                    "id": "MIG-004",
                    "irreversible": irreversible,
                    "description": "Migracao do indice de eventos",
                }
            ],
            integration={
                "endpoints": ["/api/v2/events"],
                "webhooks": ["event.created"],
            },
            changelog="Novo correlator temporal",
        )
        install_versions(root, "1.1.0")
        return root, cfg

    def test_impact_reports_restart_services_and_migration(self):
        root, cfg = self._setup(irreversible=False)
        findings = [
            Finding(
                id="VULN-1",
                kind="vulnerabilidade",
                severity="critical",
                component="dashboard_api",
                description="Escopo de tenant insuficiente",
                fix_available=True,
                recommended_action="Atualizar dashboard_api",
            )
        ]
        plan = build_plan(findings)

        impact = analyze_impact(
            cfg,
            "1.2.0",
            findings=findings,
            plan_items=plan.items,
            disk_free=50.0,
            reboot_required=False,
        )

        self.assertEqual(impact["direction"], "upgrade")
        self.assertEqual(len(impact["changes"]["components"]), 23)
        self.assertTrue(impact["data"]["migrations"])
        self.assertTrue(impact["data"]["reversible"])
        self.assertIn("ori-core.service", impact["operational"]["restart_services"])
        self.assertIn("ori-correlator.service", impact["operational"]["restart_services"])
        self.assertGreater(impact["operational"]["downtime_minutes"], 0)
        self.assertEqual(impact["integrations"]["endpoints"], ["/api/v2/events"])
        self.assertTrue(impact["integrations"]["breaking"])
        self.assertEqual(impact["risk"]["level"], "alto")
        self.assertEqual(len(impact["changes"]["items_fixed"]), 1)
        self.assertFalse(impact["blocked"])

        preconditions = {p["name"]: p for p in impact["preconditions"]}
        self.assertTrue(preconditions["espaco_em_disco"]["ok"])
        self.assertIn("backup", preconditions)
        self.assertIn("aprovacao_humana", preconditions)
        self.assertIn("reinicio", preconditions)

    def test_impact_irreversible_migration_marks_data_not_reversible(self):
        root, cfg = self._setup(irreversible=True)
        impact = analyze_impact(cfg, "1.2.0", disk_free=50.0)
        self.assertFalse(impact["data"]["reversible"])
        self.assertEqual(impact["risk"]["level"], "alto")
        self.assertIn("irreversivel", impact["risk"]["justification"])

    def test_impact_disk_precondition_fails_when_low(self):
        root, cfg = self._setup()
        impact = analyze_impact(cfg, "1.2.0", disk_free=0.5)
        disk = [p for p in impact["preconditions"] if p["name"] == "espaco_em_disco"][0]
        self.assertFalse(disk["ok"])

    def test_impact_text_rendering(self):
        root, cfg = self._setup()
        impact = analyze_impact(cfg, "1.2.0", disk_free=50.0, reboot_required=True)
        text = render_impact_text(impact)
        self.assertIn("ANALISE DE IMPACTO", text)
        self.assertIn("Servicos a reiniciar", text)
        self.assertIn("ori-core.service", text)
        self.assertIn("Indisponibilidade estimada", text)
        self.assertIn("migracoes=sim", text)
        self.assertIn("reinicio do host necessario", text)

    def test_impact_attached_to_plan_dict(self):
        root, cfg = self._setup()
        findings = [
            Finding(
                id="CMP-exporter",
                kind="desatualizado",
                severity="low",
                component="exporter",
                description="exporter 1.1.0 -> 1.2.0",
                fix_available=True,
                recommended_action="Atualizar exporter",
                payload={
                    "component": "exporter",
                    "target_version": "1.2.0",
                    "deploy": True,
                    "level": "patch",
                },
            )
        ]
        impact = analyze_impact(cfg, "1.2.0", findings=findings, disk_free=50.0)
        plan = build_plan(findings, impact=impact, target_version="1.2.0")
        payload = plan.to_dict()
        self.assertIn("impact", payload)
        self.assertEqual(payload["impact"]["target_version"], "1.2.0")


# --------------------------------------------------------------------------
# Relatorio final
# --------------------------------------------------------------------------

class TestReport(unittest.TestCase):
    def test_report_has_23_checks_and_markdown(self):
        checks = [
            ModuleCheck(
                component=name,
                version_before="1.1.0",
                version_after="1.2.0",
                status="ok",
                smoke_test="verificacao de versao",
                smoke_result="ok",
                duration_ms=1,
                critical=True,
            )
            for name in ALL_COMPONENTS
        ]
        report = build_report(
            tenant_id="tenant-teste",
            operation="upgrade",
            from_version="1.1.0",
            to_version="1.2.0",
            started_at="2026-12-27T03:00:00+00:00",
            finished_at="2026-12-27T03:04:00+00:00",
            duration_seconds=240.0,
            checks=checks,
        )
        self.assertEqual(report["checks_total"], 23)
        self.assertEqual(report["checks_summary"]["ok"], 23)
        self.assertEqual(report["verdict"], "sucesso total")
        self.assertEqual(
            [c["component"] for c in report["checks"]], list(ALL_COMPONENTS)
        )

        markdown = render_markdown(report)
        self.assertIn("Checks dos componentes (23)", markdown)
        self.assertIn("sucesso total", markdown)
        self.assertIn("| core |", markdown)
        self.assertIn("| health_probe |", markdown)

    def test_verdict_warning_when_any_aviso(self):
        checks = [
            ModuleCheck(component=name, status="ok") for name in ALL_COMPONENTS
        ]
        checks[3] = ModuleCheck(component=checks[3].component, status="aviso")
        report = build_report(
            tenant_id="t",
            operation="upgrade",
            from_version="1.1.0",
            to_version="1.2.0",
            started_at="a",
            finished_at="b",
            checks=checks,
        )
        self.assertEqual(report["verdict"], "sucesso com avisos")

    def test_verdict_rollback_when_rollback_executed(self):
        checks = [ModuleCheck(component="core", status="falha", critical=True)]
        report = build_report(
            tenant_id="t",
            operation="upgrade",
            from_version="1.1.0",
            to_version="1.2.0",
            started_at="a",
            finished_at="b",
            checks=checks,
            rollback={"executed": True, "reason": "check critico falhou", "result": "ok"},
        )
        self.assertEqual(report["verdict"], "rollback executado")


# --------------------------------------------------------------------------
# Producao e rollback automatico
# --------------------------------------------------------------------------

class TestProductionAndRollback(unittest.TestCase):
    def _setup(self, wrong_version_on=None, fail_on=None):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        cfg = Config.default(root)
        cfg.tenant_id = "tenant-teste"
        write_release(root, "1.1.0")
        write_release(root, "1.2.0")
        install_versions(root, "1.1.0")
        (root / "CHANGELOG.md").write_text("# Changelog\n", encoding="utf-8")
        write_production_release(
            cfg.production_release_path,
            ProductionRelease(
                version="1.1.0",
                installed_at="2026-12-20T03:00:00+00:00",
                tenant_id=cfg.tenant_id,
            ),
        )
        audit = AuditChain(cfg.audit_path, tenant_id=cfg.tenant_id)
        executor = FakeExecutor(
            root, fail_on=fail_on, wrong_version_on=wrong_version_on
        )
        applier = Applier(
            cfg, audit, executor, health_collector=HealthyProbes().collect
        )
        findings = [
            Finding(
                id="CMP-exporter",
                kind="desatualizado",
                severity="low",
                component="exporter",
                description="exporter 1.1.0 -> 1.2.0",
                fix_available=True,
                recommended_action="Atualizar exporter",
                payload={
                    "component": "exporter",
                    "target_version": "1.2.0",
                    "deploy": True,
                    "level": "patch",
                },
            )
        ]
        plan = build_plan(findings)
        return root, cfg, audit, applier, plan

    def test_production_release_updated_after_success(self):
        root, cfg, audit, applier, plan = self._setup()
        result = applier.apply(plan, approver="analista")

        self.assertEqual(result.status, "aplicado")
        self.assertEqual(result.new_version, "1.1.1")

        production = read_production_release(cfg.production_release_path)
        self.assertEqual(production.version, "1.1.1")
        self.assertEqual(production.previous_version, "1.1.0")
        self.assertEqual(production.operation, "upgrade")
        self.assertEqual(production.backup_id, result.backup_id)

        report = json.loads(cfg.report_json_path.read_text(encoding="utf-8"))
        self.assertEqual(report["checks_total"], 23)
        self.assertEqual(report["production_version"], "1.1.1")
        self.assertEqual(report["rollback_target"], "1.1.0")
        self.assertEqual(report["verdict"], "sucesso total")
        self.assertTrue(audit.verify())
        self.assertIn("production.updated", [r["action"] for r in audit.records()])

    def test_auto_rollback_when_critical_check_fails(self):
        root, cfg, audit, applier, plan = self._setup(wrong_version_on="exporter")
        result = applier.apply(plan, approver="analista")

        self.assertEqual(result.status, "revertido")
        self.assertTrue(result.rolled_back)
        self.assertEqual(result.verdict, "rollback executado")
        self.assertIn("check critico", result.error)

        # a producao continua na versao anterior
        production = read_production_release(cfg.production_release_path)
        self.assertEqual(production.version, "1.1.0")
        self.assertEqual((root / "VERSION").read_text(encoding="utf-8").strip(), "1.1.0")
        self.assertEqual(
            (root / "modulos" / "exporter" / "VERSION").read_text(encoding="utf-8").strip(),
            "1.1.0",
        )
        self.assertFalse((root / "modulos" / "exporter" / "artefato-novo.txt").exists())

        report = json.loads(cfg.report_json_path.read_text(encoding="utf-8"))
        self.assertEqual(report["verdict"], "rollback executado")
        self.assertTrue(report["rollback"]["executed"])
        self.assertIn("check critico", report["rollback"]["reason"])
        self.assertEqual(report["rollback"]["target_version"], "1.1.0")
        self.assertEqual(report["rollback"]["backup_id"], result.backup_id)
        self.assertEqual(report["production_version"], "1.1.0")

        failed = [c for c in report["checks"] if c["status"] == "falha"]
        self.assertTrue(any(c["component"] == "exporter" for c in failed))
        self.assertEqual(report["checks_total"], 23)

        markdown = cfg.report_md_path.read_text(encoding="utf-8")
        self.assertIn("rollback executado", markdown)
        self.assertIn("## Rollback", markdown)
        self.assertTrue(audit.verify())
        actions = [r["action"] for r in audit.records()]
        self.assertIn("apply.failed", actions)
        self.assertIn("rollback.done", actions)

    def test_rollback_after_failed_downgrade_keeps_production(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        cfg = Config.default(root)
        cfg.tenant_id = "tenant-teste"
        write_release(root, "1.1.0")
        write_release(root, "1.2.0")
        install_versions(root, "1.2.0")
        (root / "CHANGELOG.md").write_text("# Changelog\n", encoding="utf-8")
        write_production_release(
            cfg.production_release_path,
            ProductionRelease(
                version="1.2.0",
                installed_at="2026-12-20T03:00:00+00:00",
                tenant_id=cfg.tenant_id,
            ),
        )
        audit = AuditChain(cfg.audit_path, tenant_id=cfg.tenant_id)
        executor = FakeExecutor(root, fail_on="exporter")
        applier = Applier(
            cfg, audit, executor, health_collector=HealthyProbes().collect
        )

        result = applier.downgrade("1.1.0", approver="analista")

        self.assertEqual(result.status, "revertido")
        self.assertTrue(result.rolled_back)
        self.assertEqual((root / "VERSION").read_text(encoding="utf-8").strip(), "1.2.0")
        self.assertEqual(
            read_production_release(cfg.production_release_path).version, "1.2.0"
        )
        report = json.loads(cfg.report_json_path.read_text(encoding="utf-8"))
        self.assertEqual(report["operation"], "downgrade")
        self.assertEqual(report["verdict"], "rollback executado")


if __name__ == "__main__":
    unittest.main()