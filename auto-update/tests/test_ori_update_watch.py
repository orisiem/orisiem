"""Suite de testes do verificador de atualizacoes (sem rede real).

Todos os transportes sao falsos e os dados sao sinteticos.
"""

from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from ori_update_watch import semver
from ori_update_watch.applier import (
    Applier,
    ApprovalRequired,
    BackupManager,
)
from ori_update_watch.audit import AuditChain
from ori_update_watch.checker import Checker
from ori_update_watch.components import (
    CORE,
    MODULE_NAMES,
    ReleaseManifest,
    compare_components,
    read_installed_versions,
)
from ori_update_watch.config import Config, Thresholds
from ori_update_watch.health import HealthSnapshot, evaluate_health
from ori_update_watch.models import Finding
from ori_update_watch.planner import build_plan
from ori_update_watch.status import (
    build_banner,
    build_status,
    should_show_banner,
    write_status,
)
from ori_update_watch.system_linux import (
    SystemInspector,
    parse_apt_list,
    parse_simulation,
)
from ori_update_watch.transports import CommandResult
from ori_update_watch.vulns import cross_findings, load_findings
from ori_update_watch.versioning import compute_bump


# --------------------------------------------------------------------------
# Dublês de teste
# --------------------------------------------------------------------------

class FakeTransport:
    def __init__(self, responses=None):
        self.responses = responses or {}
        self.calls: list[str] = []

    def run(self, args, timeout=None):
        cmd = " ".join(args)
        self.calls.append(cmd)
        for key, result in self.responses.items():
            if key in cmd:
                return result
        return CommandResult(0, "", "")


class FakeProbes:
    def __init__(self, snapshot=None):
        self.snapshot = snapshot or HealthSnapshot(
            cpu_percent=10.0,
            mem_percent=20.0,
            disk_percent=30.0,
            ingest_queue=5,
            pipeline_latency_ms=20.0,
            eps=400.0,
            quarantine_events=0,
            services_total=3,
            services_inactive=[],
            runtime_available=True,
        )

    def collect(self):
        return self.snapshot


class FakeExecutor:
    def __init__(self, root, fail_on=None):
        self.root = Path(root)
        self.fail_on = fail_on
        self.calls: list[tuple] = []

    def upgrade_packages(self, names):
        self.calls.append(("upgrade", tuple(names)))
        if self.fail_on and self.fail_on in names:
            raise RuntimeError(f"falha simulada em {self.fail_on}")

    def deploy_component(self, name, target_version):
        self.calls.append(("deploy", name, target_version))
        if self.fail_on == name:
            raise RuntimeError(f"falha simulada no componente {name}")
        base = self.root / ("core" if name == CORE else "modulos") / name
        base.mkdir(parents=True, exist_ok=True)
        (base / "VERSION").write_text(target_version + "\n", encoding="utf-8")
        (base / "novo-arquivo.txt").write_text("gerado", encoding="utf-8")

    def rollback_packages(self, packages):
        self.calls.append(("rollback_packages", tuple(packages)))

    def run_smoke(self):
        self.calls.append(("smoke",))


# --------------------------------------------------------------------------
# Dados sinteticos
# --------------------------------------------------------------------------

APT_LIST_SAMPLE = """Listing...
openssl/noble-security 3.0.13-0ubuntu3.5 amd64 [upgradable from: 3.0.13-0ubuntu3.4]
curl/noble-updates 8.5.0-2ubuntu10.6 amd64 [upgradable from: 8.5.0-2ubuntu10.5]
linux-image-6.8.0-49-generic/noble-updates 6.8.0-49.49 amd64 [upgradable from: 6.8.0-45.45]
"""

SIM_SAMPLE = """Inst openssl [3.0.13-0ubuntu3.4] (3.0.13-0ubuntu3.5 Ubuntu:24.04/noble-security [amd64])
Inst curl [8.5.0-2ubuntu10.5] (8.5.0-2ubuntu10.6 Ubuntu:24.04/noble-updates [amd64])
Inst linux-image-6.8.0-49-generic [6.8.0-45.45] (6.8.0-49.49 Ubuntu:24.04/noble-updates [amd64])
"""


def build_manifest(root: Path, release="1.2.0", modules_version="1.2.0"):
    components = [{"name": CORE, "version": release, "kind": "core"}]
    for name in MODULE_NAMES:
        components.append({"name": name, "version": modules_version, "kind": "module"})
    data = {
        "schema": "ori.release.manifest/v1",
        "release": release,
        "released_at": "2026-12-20",
        "changelog": "https://console.ori.internal/changelog",
        "components": components,
    }
    path = root / "release-manifest.json"
    path.write_text(json.dumps(data), encoding="utf-8")
    return path


def install_versions(root: Path, version="1.1.0", skip=()):
    (root / "core").mkdir(parents=True, exist_ok=True)
    (root / "core" / "VERSION").write_text(version + "\n", encoding="utf-8")
    for name in MODULE_NAMES:
        if name in skip:
            continue
        d = root / "modulos" / name
        d.mkdir(parents=True, exist_ok=True)
        (d / "VERSION").write_text(version + "\n", encoding="utf-8")


def make_config(root: Path) -> Config:
    cfg = Config.default(root)
    cfg.tenant_id = "tenant-teste"
    return cfg


# --------------------------------------------------------------------------
# Testes
# --------------------------------------------------------------------------

class TestSystemPackages(unittest.TestCase):
    def test_security_packages_detected(self):
        packages = parse_apt_list(APT_LIST_SAMPLE)
        self.assertEqual(len(packages), 3)
        by_name = {p.name: p for p in packages}
        self.assertTrue(by_name["openssl"].is_security)
        self.assertFalse(by_name["curl"].is_security)
        self.assertEqual(by_name["openssl"].current, "3.0.13-0ubuntu3.4")
        self.assertEqual(by_name["openssl"].candidate, "3.0.13-0ubuntu3.5")

    def test_simulation_marks_security_suite(self):
        sim = parse_simulation(SIM_SAMPLE)
        self.assertIn("openssl", sim)
        self.assertTrue(sim["openssl"].is_security)
        self.assertFalse(sim["curl"].is_security)

    def test_kernel_pending_forces_reboot(self):
        transport = FakeTransport(
            {
                "apt list --upgradable": CommandResult(0, APT_LIST_SAMPLE),
                "apt-get --simulate upgrade": CommandResult(0, SIM_SAMPLE),
            }
        )
        inspector = SystemInspector(transport, reboot_probe=lambda: False)
        state = inspector.inspect()
        self.assertTrue(state.kernel_pending)
        self.assertTrue(state.reboot_required)
        self.assertIn("kernel", state.reboot_reason)
        self.assertEqual(len(state.security_packages), 1)
        self.assertEqual(len(state.regular_packages), 2)

    def test_no_kernel_no_reboot(self):
        sample = "curl/noble-updates 8.5.0-2ubuntu10.6 amd64 [upgradable from: 8.5.0-2ubuntu10.5]\n"
        transport = FakeTransport({"apt list --upgradable": CommandResult(0, sample)})
        inspector = SystemInspector(transport, reboot_probe=lambda: False)
        state = inspector.inspect()
        self.assertFalse(state.kernel_pending)
        self.assertFalse(state.reboot_required)


class TestComponents(unittest.TestCase):
    def test_manifest_has_22_modules(self):
        self.assertEqual(len(MODULE_NAMES), 22)
        self.assertEqual(len(set(MODULE_NAMES)), 22)

    def test_version_comparison_of_23_components(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            cfg = make_config(root)
            manifest_path = build_manifest(root, release="1.2.0", modules_version="1.2.0")
            install_versions(root, version="1.1.0", skip=("exporter",))
            (root / "modulos" / "detector" / "VERSION").write_text("1.2.0\n", encoding="utf-8")
            (root / "modulos" / "crypto" / "VERSION").write_text("1.3.0\n", encoding="utf-8")

            installed = read_installed_versions(cfg)
            states = compare_components(installed, ReleaseManifest.load(manifest_path))
            by_name = {s.name: s for s in states}

            self.assertEqual(len(states), 23)  # 22 modulos + nucleo
            self.assertEqual(by_name[CORE].status, "desatualizado")
            self.assertEqual(by_name["exporter"].status, "ausente")
            self.assertEqual(by_name["detector"].status, "atualizado")
            self.assertEqual(by_name["crypto"].status, "a_frente")
            outdated = [s for s in states if s.status == "desatualizado"]
            self.assertEqual(len(outdated), 20)  # 23 - detector - crypto - exporter


class TestHealthThresholds(unittest.TestCase):
    def test_overload_findings_created(self):
        thresholds = Thresholds()
        snapshot = HealthSnapshot(
            cpu_percent=99.0,
            mem_percent=88.0,
            disk_percent=40.0,
            ingest_queue=1500,
            pipeline_latency_ms=700.0,
            eps=10.0,
            quarantine_events=80,
            services_total=3,
            services_inactive=["ori-correlator.service"],
            runtime_available=True,
        )
        findings = evaluate_health(snapshot, thresholds)
        ids = {f.id for f in findings}
        self.assertIn("HLT-CPU", ids)
        self.assertIn("HLT-MEM", ids)
        self.assertIn("HLT-QUEUE", ids)
        self.assertIn("HLT-LATENCY", ids)
        self.assertIn("HLT-EPS", ids)
        self.assertIn("HLT-QUARANTINE", ids)
        self.assertIn("HLT-SVC-ori-correlator.service", ids)
        self.assertNotIn("HLT-DISK", ids)

        by_id = {f.id: f for f in findings}
        self.assertEqual(by_id["HLT-CPU"].severity, "critical")
        self.assertEqual(by_id["HLT-MEM"].severity, "high")
        self.assertTrue(all(f.kind in ("sobrecarga", "falha") for f in findings))

    def test_healthy_snapshot_has_no_findings(self):
        snapshot = HealthSnapshot(
            cpu_percent=20.0,
            mem_percent=30.0,
            disk_percent=40.0,
            ingest_queue=10,
            pipeline_latency_ms=50.0,
            eps=500.0,
            quarantine_events=0,
            services_total=3,
            services_inactive=[],
            runtime_available=True,
        )
        self.assertEqual(evaluate_health(snapshot, Thresholds()), [])

    def test_eps_ignored_when_runtime_missing(self):
        snapshot = HealthSnapshot(eps=0.0, runtime_available=False)
        findings = evaluate_health(snapshot, Thresholds())
        self.assertNotIn("HLT-EPS", {f.id for f in findings})


class TestVulnCross(unittest.TestCase):
    def test_cross_with_findings_and_known_issues(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            findings_path = root / "vuln-findings.json"
            findings_path.write_text(
                json.dumps(
                    {
                        "findings": [
                            {
                                "id": "VULN-1",
                                "component": "dashboard_api",
                                "severity": "critical",
                                "title": "Escopo de tenant insuficiente",
                                "status": "open",
                                "fix_available": True,
                                "recommended_action": "Atualizar dashboard_api",
                            },
                            {
                                "id": "VULN-2",
                                "component": "identity",
                                "severity": "medium",
                                "title": "Sessao nao invalidada",
                                "status": "closed",
                                "fix_available": True,
                            },
                        ]
                    }
                ),
                encoding="utf-8",
            )
            known = [
                {
                    "id": "KI-021",
                    "component": "correlator",
                    "severity": "high",
                    "title": "Janela cruza meia-noite",
                    "fix_available": True,
                }
            ]

            open_findings = load_findings(findings_path)
            self.assertEqual(len(open_findings), 1)

            items = cross_findings([], open_findings, known)
            self.assertEqual(len(items), 2)
            kinds = {i.kind for i in items}
            self.assertEqual(kinds, {"vulnerabilidade", "bug"})
            vuln = [i for i in items if i.kind == "vulnerabilidade"][0]
            self.assertEqual(vuln.severity, "critical")
            self.assertTrue(vuln.fix_available)


class TestPlanAndBump(unittest.TestCase):
    def _findings(self):
        return [
            Finding(
                id="MEL-1",
                kind="melhoria",
                severity="low",
                component="reporting",
                description="Novo relatorio",
                fix_available=True,
                recommended_action="Atualizar reporting",
                payload={"component": "reporting", "target_version": "1.2.0", "deploy": True, "level": "minor"},
            ),
            Finding(
                id="SEC-1",
                kind="seguranca",
                severity="critical",
                component="sistema",
                description="openssl",
                fix_available=True,
                recommended_action="Atualizar openssl",
                payload={"packages": [{"name": "openssl", "current": "3.0.13-0ubuntu3.4"}]},
            ),
            Finding(
                id="BUG-1",
                kind="bug",
                severity="medium",
                component="exporter",
                description="CSV truncado",
                fix_available=True,
                recommended_action="Atualizar exporter",
                payload={"component": "exporter", "target_version": "1.2.0", "deploy": True, "level": "patch"},
            ),
        ]

    def test_plan_orders_security_first(self):
        plan = build_plan(self._findings())
        phases = [i.phase for i in plan.items]
        self.assertEqual(phases[0], "seguranca")
        self.assertEqual(phases[1], "bug")
        self.assertEqual(phases[2], "melhoria")
        self.assertEqual(plan.risk, "alto")
        self.assertGreater(plan.estimated_minutes, 0)

    def test_bump_patch_for_bug_only(self):
        items = [i for i in build_plan(self._findings()).items if i.kind in ("seguranca", "bug")]
        self.assertEqual(compute_bump(items), "patch")

    def test_bump_minor_for_new_component(self):
        items = build_plan(self._findings()).items
        self.assertEqual(compute_bump(items), "minor")

    def test_bump_none_without_items(self):
        self.assertIsNone(compute_bump([]))

    def test_major_only_manual(self):
        self.assertEqual(semver.bump("1.4.2", "major"), "2.0.0")
        items = [Finding(id="X", kind="bug", severity="low", component="c", description="d", fix_available=True)]
        plan = build_plan(items)
        self.assertEqual(plan.bump, "patch")


class TestApplyAndRollback(unittest.TestCase):
    def _prepare(self, fail_on=None, approver="analista"):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        cfg = make_config(root)
        install_versions(root, version="1.1.0")
        (root / "CHANGELOG.md").write_text("# Changelog\n", encoding="utf-8")
        (root / "VERSION").write_text("1.1.0\n", encoding="utf-8")

        audit = AuditChain(cfg.audit_path, tenant_id=cfg.tenant_id)
        executor = FakeExecutor(root, fail_on=fail_on)
        applier = Applier(cfg, audit, executor, health_collector=lambda: HealthSnapshot(
            cpu_percent=10.0, mem_percent=10.0, disk_percent=10.0,
            ingest_queue=1, pipeline_latency_ms=10.0, eps=300.0,
            quarantine_events=0, services_total=1, services_inactive=[],
            runtime_available=True,
        ))
        findings = [
            Finding(
                id="CMP-exporter",
                kind="desatualizado",
                severity="low",
                component="exporter",
                description="exporter 1.1.0 -> 1.2.0",
                fix_available=True,
                recommended_action="Atualizar exporter",
                payload={"component": "exporter", "target_version": "1.2.0", "deploy": True, "level": "patch"},
            ),
            Finding(
                id="CMP-detector",
                kind="desatualizado",
                severity="low",
                component="detector",
                description="detector 1.1.0 -> 1.2.0",
                fix_available=True,
                recommended_action="Atualizar detector",
                payload={"component": "detector", "target_version": "1.2.0", "deploy": True, "level": "patch"},
            ),
        ]
        plan = build_plan(findings)
        return root, cfg, audit, executor, applier, plan, approver

    def test_apply_requires_approval(self):
        _, _, _, _, applier, plan, _ = self._prepare()
        with self.assertRaises(ApprovalRequired):
            applier.apply(plan, approver="")

    def test_apply_success_bumps_patch(self):
        root, cfg, audit, executor, applier, plan, approver = self._prepare()
        result = applier.apply(plan, approver=approver)
        self.assertEqual(result.status, "aplicado")
        self.assertFalse(result.rolled_back)
        self.assertEqual(result.previous_version, "1.1.0")
        self.assertEqual(result.new_version, "1.1.1")
        self.assertEqual((root / "VERSION").read_text(encoding="utf-8").strip(), "1.1.1")
        self.assertIn("1.1.1", (root / "CHANGELOG.md").read_text(encoding="utf-8"))
        self.assertTrue(audit.verify())

    def test_rollback_on_simulated_failure(self):
        root, cfg, audit, executor, applier, plan, approver = self._prepare(fail_on="detector")
        original_version = (root / "modulos" / "exporter" / "VERSION").read_text(encoding="utf-8")

        result = applier.apply(plan, approver=approver)

        self.assertEqual(result.status, "revertido")
        self.assertTrue(result.rolled_back)
        self.assertIn("detector", result.error)
        # versao da solucao intacta
        self.assertEqual((root / "VERSION").read_text(encoding="utf-8").strip(), "1.1.0")
        self.assertEqual(result.new_version, "1.1.0")
        # arquivo do componente restaurado e artefato novo removido
        self.assertEqual(
            (root / "modulos" / "exporter" / "VERSION").read_text(encoding="utf-8"),
            original_version,
        )
        self.assertFalse((root / "modulos" / "exporter" / "novo-arquivo.txt").exists())
        self.assertTrue(audit.verify())
        actions = [r["action"] for r in audit.records()]
        self.assertIn("apply.failed", actions)
        self.assertIn("rollback.done", actions)

    def test_backup_manifest_checksums(self):
        root, cfg, _, _, applier, _, _ = self._prepare()
        backup = applier.backups.create("bk-teste")
        self.assertIn("VERSION", backup["files"])
        self.assertIn("modulos/exporter/VERSION", backup["files"])
        self.assertEqual(len(backup["files"]["VERSION"]["sha256"]), 64)


class TestStatusAndBanner(unittest.TestCase):
    def test_status_generation_with_update(self):
        findings = [
            Finding(id="SEC-1", kind="seguranca", severity="critical", component="sistema",
                    description="openssl", fix_available=True, recommended_action="Atualizar"),
            Finding(id="VULN-1", kind="vulnerabilidade", severity="critical", component="dashboard_api",
                    description="escopo de tenant", fix_available=True, recommended_action="Atualizar"),
            Finding(id="BUG-1", kind="bug", severity="high", component="exporter",
                    description="CSV truncado", fix_available=True, recommended_action="Atualizar"),
        ]
        status = build_status(
            current_version="1.1.0",
            available_version="1.2.0",
            findings=findings,
            generated_at="2026-12-27T03:30:00+00:00",
            changelog_url="https://console.ori.internal/changelog",
            tenant_id="tenant-teste",
        )
        self.assertTrue(status["update_available"])
        self.assertEqual(status["counts"]["critical"], 2)
        self.assertEqual(status["counts"]["high"], 1)
        self.assertEqual(status["counts"]["total"], 3)
        self.assertEqual(status["tenant_id"], "tenant-teste")
        self.assertEqual(len(status["items"]), 3)
        self.assertTrue(should_show_banner(status))
        self.assertIn("Nova versao 1.2.0 disponivel", status["banner"]["message"])
        self.assertIn("2 criticas", status["banner"]["message"])

    def test_banner_never_shows_without_update(self):
        findings = [
            Finding(id="BUG-1", kind="bug", severity="low", component="exporter",
                    description="detalhe", fix_available=True, recommended_action="nada"),
        ]
        status = build_status(
            current_version="1.2.0",
            available_version="1.2.0",
            findings=findings,
            generated_at="2026-12-27T03:30:00+00:00",
        )
        self.assertFalse(status["update_available"])
        self.assertFalse(should_show_banner(status))
        self.assertIsNone(build_banner(status))
        self.assertIsNone(status["banner"])

    def test_write_status_creates_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "www" / "update-status.json"
            status = build_status("1.1.0", "1.2.0", [], "2026-12-27T03:30:00+00:00")
            write_status(path, status)
            self.assertTrue(path.exists())
            data = json.loads(path.read_text(encoding="utf-8"))
            self.assertEqual(data["schema"], "ori.update.status/v1")
            self.assertEqual(data["current_version"], "1.1.0")


class TestAuditChain(unittest.TestCase):
    def test_chain_integrity_and_tamper_detection(self):
        with tempfile.TemporaryDirectory() as tmp:
            chain = AuditChain(Path(tmp) / "audit.jsonl", tenant_id="tenant-teste")
            chain.append("check.completed", {"findings": 3})
            chain.append("apply.approval", {"approver": "analista"})
            chain.append("apply.success", {"new_version": "1.1.1"})
            self.assertTrue(chain.verify())
            self.assertEqual(len(chain.records()), 3)

            path = Path(tmp) / "audit.jsonl"
            lines = path.read_text(encoding="utf-8").splitlines()
            record = json.loads(lines[1])
            record["payload"]["approver"] = "outro"
            lines[1] = json.dumps(record, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
            path.write_text("\n".join(lines) + "\n", encoding="utf-8")
            self.assertFalse(chain.verify())


class TestCheckerEndToEnd(unittest.TestCase):
    def test_full_check_pipeline(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            cfg = make_config(root)
            build_manifest(root, release="1.2.0", modules_version="1.2.0")
            install_versions(root, version="1.1.0")
            (root / "VERSION").write_text("1.1.0\n", encoding="utf-8")

            (root / "var" / "runtime").mkdir(parents=True, exist_ok=True)
            (root / "var" / "runtime" / "pipeline.json").write_text(
                json.dumps({"ingest_queue": 20, "pipeline_latency_ms": 100, "eps": 300, "quarantine_events": 2}),
                encoding="utf-8",
            )
            cfg.findings.write_text(
                json.dumps(
                    {
                        "findings": [
                            {
                                "id": "VULN-2026-001",
                                "component": "dashboard_api",
                                "severity": "critical",
                                "title": "Escopo de tenant insuficiente",
                                "status": "open",
                                "fix_available": True,
                            }
                        ]
                    }
                ),
                encoding="utf-8",
            )
            cfg.known_issues.write_text(
                json.dumps(
                    {
                        "issues": [
                            {
                                "id": "KI-021",
                                "component": "correlator",
                                "severity": "high",
                                "title": "Janela cruza meia-noite",
                                "status": "open",
                                "fix_available": True,
                            }
                        ]
                    }
                ),
                encoding="utf-8",
            )

            transport = FakeTransport(
                {
                    "apt list --upgradable": CommandResult(0, APT_LIST_SAMPLE),
                    "apt-get --simulate upgrade": CommandResult(0, SIM_SAMPLE),
                    "systemctl list-units": CommandResult(
                        0,
                        "ori-core.service loaded active running ORI core\n"
                        "ori-ingest.service loaded active running ORI ingest\n",
                    ),
                }
            )
            inspector = SystemInspector(transport, reboot_probe=lambda: False)
            probes = FakeProbes()
            audit = AuditChain(cfg.audit_path, tenant_id=cfg.tenant_id)

            checker = Checker(cfg, inspector, probes, audit)
            result = checker.run()

            self.assertEqual(len(result.components), 23)
            self.assertEqual(result.current_version, "1.1.0")
            self.assertEqual(result.available_version, "1.2.0")

            kinds = {f.kind for f in result.findings}
            self.assertIn("seguranca", kinds)
            self.assertIn("vulnerabilidade", kinds)
            self.assertIn("bug", kinds)
            self.assertIn("desatualizado", kinds)

            self.assertIsNotNone(result.plan)
            self.assertEqual(result.plan.items[0].phase, "seguranca")
            self.assertEqual(result.plan.bump, "minor")  # 22 modulos major/minor -> minor

            status = result.to_status(cfg)
            write_status(cfg.status_path, status)
            saved = json.loads(cfg.status_path.read_text(encoding="utf-8"))
            self.assertTrue(saved["update_available"])
            self.assertTrue(should_show_banner(saved))
            self.assertTrue(audit.verify())
            self.assertEqual(audit.records()[-1]["action"], "check.completed")


if __name__ == "__main__":
    unittest.main()