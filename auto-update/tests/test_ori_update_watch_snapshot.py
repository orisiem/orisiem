"""Testes do snapshot obrigatorio pre-instalacao.

Cobre: snapshot integro libera a instalacao, snapshot corrompido aborta,
espaco insuficiente aborta, rollback restaura a partir do snapshot,
retencao de snapshots e production-release com snapshot_id.
Nenhuma rede real: transportes falsos e dados sinteticos.
"""

from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from ori_update_watch.applier import Applier
from ori_update_watch.audit import AuditChain
from ori_update_watch.components import CORE, MODULE_NAMES
from ori_update_watch.config import Config
from ori_update_watch.health import HealthSnapshot
from ori_update_watch.models import Finding
from ori_update_watch.planner import build_plan
from ori_update_watch.production import (
    ProductionRelease,
    read_production_release,
    write_production_release,
)
from ori_update_watch.snapshot import (
    SnapshotInsufficientSpace,
    SnapshotManager,
    SnapshotVerificationError,
    sha256_file,
)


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


def write_state(root: Path, version: str = "1.1.0") -> None:
    install_versions(root, version)
    (root / "CHANGELOG.md").write_text("# Changelog\n\n## [1.1.0]\n", encoding="utf-8")
    (root / "etc").mkdir(parents=True, exist_ok=True)
    (root / "etc" / "update-watch.json").write_text(
        json.dumps({"tenant_id": "tenant-teste"}), encoding="utf-8"
    )
    (root / "var" / "data").mkdir(parents=True, exist_ok=True)
    (root / "var" / "data" / "events.db").write_text("dados sinteticos", encoding="utf-8")


class FakeExecutor:
    def __init__(self, root, fail_on=None):
        self.root = Path(root)
        self.fail_on = fail_on
        self.calls: list[tuple] = []

    def upgrade_packages(self, names):
        self.calls.append(("upgrade", tuple(names)))

    def deploy_component(self, name, target_version):
        self.calls.append(("deploy", name, target_version))
        if self.fail_on == name:
            raise RuntimeError(f"falha simulada no componente {name}")
        base = self.root / ("core" if name == CORE else "modulos") / name
        base.mkdir(parents=True, exist_ok=True)
        (base / "VERSION").write_text(target_version + "\n", encoding="utf-8")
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


class CorruptingSnapshotManager(SnapshotManager):
    """Corrompe o snapshot logo apos a criacao (simula falha de integridade)."""

    def create(self, *args, **kwargs):
        manifest = super().create(*args, **kwargs)
        target = (
            self.snapshots_dir
            / manifest["snapshot_id"]
            / "files"
            / "VERSION"
        )
        target.write_text("corrompido\n", encoding="utf-8")
        return manifest


def make_plan():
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
        ),
        Finding(
            id="CMP-detector",
            kind="desatualizado",
            severity="low",
            component="detector",
            description="detector 1.1.0 -> 1.2.0",
            fix_available=True,
            recommended_action="Atualizar detector",
            payload={
                "component": "detector",
                "target_version": "1.2.0",
                "deploy": True,
                "level": "patch",
            },
        ),
    ]
    return build_plan(findings)


class SnapshotTestBase(unittest.TestCase):
    def _setup(self, snapshots=None, fail_on=None):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        cfg = Config.default(root)
        cfg.tenant_id = "tenant-teste"
        write_state(root, "1.1.0")
        write_production_release(
            cfg.production_release_path,
            ProductionRelease(
                version="1.1.0",
                installed_at="2026-12-20T03:00:00+00:00",
                tenant_id=cfg.tenant_id,
            ),
        )
        audit = AuditChain(cfg.audit_path, tenant_id=cfg.tenant_id)
        executor = FakeExecutor(root, fail_on=fail_on)
        applier = Applier(
            cfg,
            audit,
            executor,
            health_collector=HealthyProbes().collect,
            snapshots=snapshots,
        )
        return root, cfg, audit, executor, applier


# --------------------------------------------------------------------------
# Snapshot: criacao, verificacao e retencao
# --------------------------------------------------------------------------

class TestSnapshotIntegrity(SnapshotTestBase):
    def test_manifest_contains_checksums_configs_data_and_versions(self):
        root, cfg, _, _, applier = self._setup()
        manifest = applier.snapshots.create("snap-1", version="1.1.0")

        files = manifest["files"]
        self.assertIn("VERSION", files)
        self.assertIn("CHANGELOG.md", files)
        self.assertIn("etc/update-watch.json", files)
        self.assertIn("var/data/events.db", files)
        self.assertIn("var/production-release.json", files)
        for name in MODULE_NAMES:
            self.assertIn(f"modulos/{name}/VERSION", files)
        self.assertIn("core/VERSION", files)

        self.assertEqual(len(manifest["manifest_sha256"]), 64)
        for rel, meta in files.items():
            self.assertEqual(len(meta["sha256"]), 64)
            self.assertEqual(
                meta["sha256"],
                sha256_file(applier.snapshots.snapshots_dir / "snap-1" / "files" / rel),
            )
        # verificacao imediata: integro
        self.assertEqual(applier.snapshots.verify("snap-1")["snapshot_id"], "snap-1")

    def test_verify_detects_corrupted_file(self):
        root, cfg, _, _, applier = self._setup()
        applier.snapshots.create("snap-1", version="1.1.0")
        target = applier.snapshots.snapshots_dir / "snap-1" / "files" / "VERSION"
        target.write_text("corrompido\n", encoding="utf-8")

        with self.assertRaises(SnapshotVerificationError) as ctx:
            applier.snapshots.verify("snap-1")
        self.assertIn("checksum divergente", str(ctx.exception))

    def test_verify_detects_missing_file(self):
        root, cfg, _, _, applier = self._setup()
        applier.snapshots.create("snap-1", version="1.1.0")
        (applier.snapshots.snapshots_dir / "snap-1" / "files" / "VERSION").unlink()

        with self.assertRaises(SnapshotVerificationError) as ctx:
            applier.snapshots.verify("snap-1")
        self.assertIn("ausente", str(ctx.exception))

    def test_verify_detects_manifest_tampering(self):
        root, cfg, _, _, applier = self._setup()
        applier.snapshots.create("snap-1", version="1.1.0")
        manifest_path = applier.snapshots.snapshots_dir / "snap-1" / "manifest.json"
        data = json.loads(manifest_path.read_text(encoding="utf-8"))
        data["files"]["VERSION"]["sha256"] = "0" * 64
        manifest_path.write_text(json.dumps(data), encoding="utf-8")

        with self.assertRaises(SnapshotVerificationError) as ctx:
            applier.snapshots.verify("snap-1")
        self.assertIn("manifesto", str(ctx.exception))

    def test_insufficient_space_raises(self):
        root, cfg, _, _, _ = self._setup()
        manager = SnapshotManager(
            root,
            cfg.snapshots_dir,
            cfg.tenant_id,
            disk_free_fn=lambda: 0,
        )
        with self.assertRaises(SnapshotInsufficientSpace) as ctx:
            manager.create("snap-1", version="1.1.0")
        self.assertIn("espaco insuficiente", str(ctx.exception))

    def test_retention_keeps_minimum_and_production_snapshot(self):
        root, cfg, _, _, applier = self._setup()
        for idx in range(1, 6):
            applier.snapshots.create(f"snap-{idx}", version=f"1.0.{idx}")

        removed = applier.snapshots.prune(keep_ids=["snap-1"])

        self.assertEqual(removed, ["snap-2"])
        remaining = [i.snapshot_id for i in applier.snapshots.list()]
        self.assertEqual(remaining, ["snap-1", "snap-3", "snap-4", "snap-5"])
        # os 3 mais recentes sempre ficam
        self.assertEqual(len(remaining), 4)


# --------------------------------------------------------------------------
# Snapshot obrigatorio no fluxo de instalacao
# --------------------------------------------------------------------------

class TestSnapshotInstallFlow(SnapshotTestBase):
    def test_integral_snapshot_allows_install(self):
        root, cfg, audit, executor, applier = self._setup()
        result = applier.apply(make_plan(), approver="analista")

        self.assertEqual(result.status, "aplicado")
        self.assertEqual(result.new_version, "1.1.1")
        self.assertTrue(result.snapshot_id.startswith("snap-"))
        self.assertEqual(result.backup_id, result.snapshot_id)

        # snapshot criado, verificado e presente no disco
        sdir = applier.snapshots.snapshots_dir / result.snapshot_id
        self.assertTrue((sdir / "manifest.json").exists())
        self.assertEqual(applier.snapshots.verify(result.snapshot_id)["version"], "1.1.0")

        actions = [r["action"] for r in audit.records()]
        self.assertIn("snapshot.created", actions)
        self.assertIn("snapshot.verified", actions)
        self.assertLess(actions.index("snapshot.verified"), actions.index("apply.item"))
        self.assertNotIn("snapshot.aborted", actions)
        self.assertTrue(audit.verify())

        # production-release aponta para o snapshot da instalacao
        production = read_production_release(cfg.production_release_path)
        self.assertEqual(production.version, "1.1.1")
        self.assertEqual(production.snapshot_id, result.snapshot_id)

        report = json.loads(cfg.report_json_path.read_text(encoding="utf-8"))
        self.assertEqual(report["snapshot_id"], result.snapshot_id)
        self.assertEqual(report["checks_total"], 23)

    def test_corrupted_snapshot_aborts_install(self):
        root, cfg, _, _, _ = self._setup()
        manager = CorruptingSnapshotManager(root, cfg.snapshots_dir, cfg.tenant_id)
        audit = AuditChain(cfg.audit_path, tenant_id=cfg.tenant_id)
        executor = FakeExecutor(root)
        applier = Applier(
            cfg, audit, executor, health_collector=HealthyProbes().collect, snapshots=manager
        )

        result = applier.apply(make_plan(), approver="analista")

        self.assertEqual(result.status, "abortado")
        self.assertIn("snapshot corrompido", result.error)
        self.assertIn("checksum divergente", result.error)
        self.assertFalse(result.rolled_back)
        # nada foi alterado: executor nao executou etapa alguma
        self.assertEqual(executor.calls, [])
        self.assertEqual((root / "VERSION").read_text(encoding="utf-8").strip(), "1.1.0")
        self.assertEqual(
            (root / "modulos" / "exporter" / "VERSION").read_text(encoding="utf-8").strip(),
            "1.1.0",
        )
        self.assertFalse((root / "modulos" / "exporter" / "artefato-novo.txt").exists())
        # producao intacta
        self.assertEqual(
            read_production_release(cfg.production_release_path).version, "1.1.0"
        )
        # registro em auditoria e snapshot invalido descartado
        actions = [r["action"] for r in audit.records()]
        self.assertIn("snapshot.aborted", actions)
        self.assertNotIn("apply.item", actions)
        self.assertTrue(audit.verify())
        self.assertFalse(
            (manager.snapshots_dir / result.snapshot_id).exists()
        )

    def test_insufficient_space_aborts_install(self):
        root, cfg, _, _, _ = self._setup()
        manager = SnapshotManager(
            root, cfg.snapshots_dir, cfg.tenant_id, disk_free_fn=lambda: 0
        )
        audit = AuditChain(cfg.audit_path, tenant_id=cfg.tenant_id)
        executor = FakeExecutor(root)
        applier = Applier(
            cfg, audit, executor, health_collector=HealthyProbes().collect, snapshots=manager
        )

        result = applier.apply(make_plan(), approver="analista")

        self.assertEqual(result.status, "abortado")
        self.assertIn("espaco insuficiente", result.error)
        self.assertEqual(executor.calls, [])
        self.assertEqual((root / "VERSION").read_text(encoding="utf-8").strip(), "1.1.0")
        self.assertIn("snapshot.aborted", [r["action"] for r in audit.records()])
        self.assertTrue(audit.verify())

    def test_rollback_restores_from_snapshot(self):
        root, cfg, audit, executor, applier = self._setup(fail_on="detector")
        before = {
            "VERSION": (root / "VERSION").read_text(encoding="utf-8"),
            "exporter": (root / "modulos" / "exporter" / "VERSION").read_text(
                encoding="utf-8"
            ),
            "events": (root / "var" / "data" / "events.db").read_text(encoding="utf-8"),
            "watch": (root / "etc" / "update-watch.json").read_text(encoding="utf-8"),
        }

        result = applier.apply(make_plan(), approver="analista")

        self.assertEqual(result.status, "revertido")
        self.assertTrue(result.rolled_back)
        self.assertEqual(result.verdict, "rollback executado")
        self.assertTrue(result.snapshot_id.startswith("snap-"))

        # restaurado exatamente a partir do snapshot
        self.assertEqual((root / "VERSION").read_text(encoding="utf-8"), before["VERSION"])
        self.assertEqual(
            (root / "modulos" / "exporter" / "VERSION").read_text(encoding="utf-8"),
            before["exporter"],
        )
        self.assertEqual(
            (root / "var" / "data" / "events.db").read_text(encoding="utf-8"),
            before["events"],
        )
        self.assertEqual(
            (root / "etc" / "update-watch.json").read_text(encoding="utf-8"),
            before["watch"],
        )
        # artefato criado durante a instalacao foi removido
        self.assertFalse((root / "modulos" / "exporter" / "artefato-novo.txt").exists())
        # snapshot permanece disponivel para auditoria/rollback manual
        self.assertEqual(
            applier.snapshots.verify(result.snapshot_id)["version"], "1.1.0"
        )

        actions = [r["action"] for r in audit.records()]
        self.assertIn("snapshot.verified", actions)
        self.assertIn("apply.failed", actions)
        self.assertIn("rollback.done", actions)
        self.assertTrue(audit.verify())

        report = json.loads(cfg.report_json_path.read_text(encoding="utf-8"))
        self.assertEqual(report["verdict"], "rollback executado")
        self.assertTrue(report["rollback"]["executed"])
        self.assertEqual(report["rollback"]["snapshot_id"], result.snapshot_id)
        self.assertEqual(report["snapshot_id"], result.snapshot_id)

    def test_manual_rollback_uses_snapshot(self):
        root, cfg, audit, executor, applier = self._setup()
        result = applier.apply(make_plan(), approver="analista")
        self.assertEqual(result.status, "aplicado")
        self.assertEqual((root / "VERSION").read_text(encoding="utf-8").strip(), "1.1.1")

        manual = applier.rollback(result.snapshot_id, approver="analista")

        self.assertEqual(manual.status, "revertido")
        self.assertEqual((root / "VERSION").read_text(encoding="utf-8").strip(), "1.1.0")
        self.assertEqual(
            (root / "modulos" / "exporter" / "VERSION").read_text(encoding="utf-8").strip(),
            "1.1.0",
        )
        self.assertTrue(audit.verify())


if __name__ == "__main__":
    unittest.main()