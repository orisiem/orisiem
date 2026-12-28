"""Aplicacao do plano (upgrade e downgrade) com SNAPSHOT OBRIGATORIO.

Ordem: aprovacao humana -> snapshot completo -> verificacao de integridade
(aborta se falhar) -> execucao ordenada -> testes de fumaça -> health check
-> check dos 23 componentes -> nova versao -> production-release -> relatorio
-> retencao de snapshots. Qualquer falha executa ROLLBACK a partir do snapshot.
"""

from __future__ import annotations

import hashlib
import json
import shlex
import shutil
import time
from dataclasses import asdict, dataclass, field, is_dataclass
from datetime import datetime, timezone
from pathlib import Path

from . import semver
from .components import ALL_COMPONENTS, read_installed_versions
from .downgrade import build_downgrade_plan
from .health import evaluate_health
from .production import (
    ProductionRelease,
    read_production_release,
    write_production_release,
)
from .report import (
    VERDICT_ROLLBACK,
    VERDICT_SUCCESS,
    VERDICT_WARNING,
    ModuleCheck,
    build_report,
    write_report,
)
from .releases import (
    DowngradeBlocked,
    ReleaseHistory,
    UnknownRelease,
    blocker_message,
    find_blocking_migrations,
)
from .snapshot import SnapshotError, SnapshotManager
from .versioning import compute_bump, read_version, update_changelog, write_version

NOOP_KINDS = ("downgrade", "revertido")


class ApprovalRequired(Exception):
    """Aplicacao sem aprovacao humana registrada."""


class ApplyFailed(Exception):
    """Falha durante a aplicacao (dispara rollback)."""


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _health_dict(snapshot) -> dict:
    if snapshot is None:
        return {}
    if is_dataclass(snapshot):
        return asdict(snapshot)
    if isinstance(snapshot, dict):
        return dict(snapshot)
    return {}


@dataclass
class ApplyResult:
    status: str
    previous_version: str
    new_version: str
    backup_id: str
    applied: list[str] = field(default_factory=list)
    error: str = ""
    rolled_back: bool = False
    direction: str = "upgrade"
    verdict: str = ""
    rollback_target: str = ""
    report_json: str = ""
    report_md: str = ""
    snapshot_id: str = ""

    def to_dict(self) -> dict:
        return asdict(self)


class BackupManager:
    """Backup com manifesto e checksums por arquivo (mantido por compatibilidade)."""

    def __init__(self, root, backups_dir, tenant_id="global", targets=None):
        self.root = Path(root)
        self.backups_dir = Path(backups_dir)
        self.tenant_id = tenant_id
        self.targets = list(targets or ["VERSION", "CHANGELOG.md", "modulos", "core"])

    def _iter_files(self):
        for rel in self.targets:
            base = self.root / rel
            if base.is_file():
                yield rel, base
            elif base.is_dir():
                for path in sorted(base.rglob("*")):
                    if path.is_file():
                        yield str(path.relative_to(self.root)), path

    def create(self, backup_id: str, packages: list[dict] | None = None) -> dict:
        bdir = self.backups_dir / backup_id
        files_dir = bdir / "files"
        files_dir.mkdir(parents=True, exist_ok=True)

        manifest = {
            "backup_id": backup_id,
            "created_at": _now(),
            "tenant_id": self.tenant_id,
            "root": str(self.root),
            "targets": self.targets,
            "files": {},
            "packages": packages or [],
        }

        for rel, src in self._iter_files():
            dst = files_dir / rel
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(src, dst)
            manifest["files"][rel] = {
                "sha256": _sha256_file(src),
                "size": src.stat().st_size,
            }

        (bdir / "manifest.json").write_text(
            json.dumps(manifest, indent=2, ensure_ascii=False), encoding="utf-8"
        )
        return manifest

    def restore(self, backup_id: str) -> dict:
        bdir = self.backups_dir / backup_id
        manifest_path = bdir / "manifest.json"
        if not manifest_path.exists():
            raise ApplyFailed(f"backup inexistente: {backup_id}")
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        keep = set(manifest.get("files", {}))

        for rel, path in list(self._iter_files()):
            if rel not in keep:
                path.unlink()

        for rel, meta in manifest.get("files", {}).items():
            src = bdir / "files" / rel
            dst = self.root / rel
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(src, dst)
            if _sha256_file(dst) != meta["sha256"]:
                raise ApplyFailed(f"checksum divergente ao restaurar {rel}")

        return manifest


class SubprocessStepExecutor:
    """Executor real das etapas do plano."""

    def __init__(self, transport, config) -> None:
        self.transport = transport
        self.config = config

    def upgrade_packages(self, names: list[str]) -> None:
        for name in names:
            res = self.transport.run(["apt-get", "install", "-y", "--only-upgrade", name])
            if not res.ok:
                raise ApplyFailed(f"falha ao atualizar {name}: {res.stderr.strip()}")

    def _artifact_source(self, name: str, target_version: str) -> Path | None:
        candidates = [
            Path(self.config.staging_dir) / name,
            Path(self.config.releases_dir) / (target_version or "") / "artifacts" / name,
        ]
        for candidate in candidates:
            if candidate.exists():
                return candidate
        return None

    def _component_destination(self, name: str) -> Path:
        root = Path(self.config.root)
        if name == "core":
            return root / "core"
        return root / "modulos" / name

    def deploy_component(self, name: str, target_version: str) -> None:
        source = self._artifact_source(name, target_version)
        if source is None:
            raise ApplyFailed(
                f"componente sem artefato em staging nem no arquivo de releases: {name}"
            )
        destination = self._component_destination(name)
        if destination.exists():
            shutil.rmtree(destination)
        destination.parent.mkdir(parents=True, exist_ok=True)
        shutil.copytree(source, destination)
        (destination / "VERSION").write_text(target_version + "\n", encoding="utf-8")

    def rollback_packages(self, packages: list[tuple[str, str]]) -> None:
        for name, version in packages:
            self.transport.run(["apt-get", "install", "-y", f"{name}={version}"])

    def run_smoke(self) -> None:
        for command in self.config.smoke_commands:
            args = shlex.split(command)
            if not args:
                continue
            res = self.transport.run(args)
            if not res.ok:
                raise ApplyFailed(f"teste de fumaca falhou: {command}")


class Applier:
    def __init__(
        self,
        config,
        audit,
        executor,
        backup_manager: BackupManager | None = None,
        health_collector=None,
        clock=None,
        history: ReleaseHistory | None = None,
        snapshots: SnapshotManager | None = None,
    ) -> None:
        self.config = config
        self.audit = audit
        self.executor = executor
        self.backups = backup_manager or BackupManager(
            config.root, config.backups_dir, config.tenant_id, config.backup_paths
        )
        self.health_collector = health_collector
        self.clock = clock or _now
        self.history = history or ReleaseHistory(config.releases_dir)
        self.snapshots = snapshots or SnapshotManager(
            config.root,
            config.snapshots_dir,
            config.tenant_id,
            targets=getattr(config, "snapshot_targets", None) or None,
            space_factor=getattr(config, "snapshot_space_factor", 1.2),
            keep_min=getattr(config, "snapshot_keep_min", 3),
            min_free_mb=getattr(config, "snapshot_min_free_mb", 0.0),
        )

    # ---------------------------------------------------------------- infra

    def _snapshot_id(self) -> str:
        return "snap-" + datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")

    def _execute(self, item) -> None:
        payload = item.payload or {}
        packages = payload.get("packages")
        if packages:
            self.executor.upgrade_packages([p["name"] for p in packages])
            return
        if payload.get("component") and payload.get("deploy"):
            self.executor.deploy_component(
                payload["component"], payload.get("target_version", "")
            )
            return

    def _post_health_check(self, plan):
        if self.health_collector is None:
            return None
        snapshot = self.health_collector()
        findings = evaluate_health(snapshot, self.config.thresholds)
        baseline = set(plan.baseline_critical_ids or [])
        new_critical = [
            f for f in findings if f.severity == "critical" and f.id not in baseline
        ]
        if new_critical:
            raise ApplyFailed(
                "health check reprovado: "
                + "; ".join(f.description for f in new_critical)
            )
        return snapshot

    def _smoke_info(self) -> tuple[str, str]:
        commands = list(getattr(self.config, "smoke_commands", []) or [])
        if commands:
            return " && ".join(commands), "ok"
        return "verificacao de versao do componente", "ok"

    def _module_checks(self, before: dict, target_map: dict) -> list[ModuleCheck]:
        after = read_installed_versions(self.config)
        smoke_label, smoke_result = self._smoke_info()
        checks: list[ModuleCheck] = []
        for name in ALL_COMPONENTS:
            started = time.perf_counter()
            before_version = before.get(name, "")
            after_version = after.get(name, "")
            expected = target_map.get(name) or before_version
            critical = name in target_map
            if expected and after_version == expected:
                status = "ok"
                detail = ""
            elif not expected and not after_version:
                status = "aviso"
                detail = "componente ausente antes e depois da instalacao"
            else:
                status = "falha"
                detail = (
                    f"esperado {expected or '-'}, obtido {after_version or 'ausente'}"
                )
            duration_ms = int(round((time.perf_counter() - started) * 1000))
            checks.append(
                ModuleCheck(
                    component=name,
                    version_before=before_version,
                    version_after=after_version,
                    status=status,
                    smoke_test=smoke_label,
                    smoke_result=smoke_result if status == "ok" else "nao aplicavel",
                    duration_ms=duration_ms,
                    critical=critical,
                    detail=detail,
                )
            )
        return checks

    def _finalize_version(
        self,
        plan,
        current_version: str,
        manual_major: bool,
        direction: str,
        explicit_target: str,
    ) -> str:
        if direction == "downgrade":
            new_version = explicit_target or plan.target_version or current_version
            write_version(self.config.version_file, new_version)
            update_changelog(self.config.changelog_path, new_version, plan.items)
            return new_version

        kind = compute_bump(plan.items)
        if manual_major:
            kind = "major"
        if kind is None:
            return current_version
        new_version = semver.bump(current_version, kind)
        write_version(self.config.version_file, new_version)
        update_changelog(self.config.changelog_path, new_version, plan.items)
        return new_version

    # --------------------------------------------------------- snapshot/abort

    def _abort(self, snapshot_id, current_version, direction, rollback_target, reason, stage):
        self.audit.append(
            "snapshot.aborted",
            {
                "tenant_id": self.config.tenant_id,
                "snapshot_id": snapshot_id,
                "direction": direction,
                "stage": stage,
                "reason": reason,
                "current_version": current_version,
                "rollback_target": rollback_target,
            },
        )
        return ApplyResult(
            status="abortado",
            previous_version=current_version,
            new_version=current_version,
            backup_id=snapshot_id,
            snapshot_id=snapshot_id,
            error=reason,
            direction=direction,
            rollback_target=rollback_target,
        )

    # ------------------------------------------------------------ instalacao

    def _install(
        self,
        plan,
        approver: str,
        note: str,
        manual_major: bool,
        direction: str,
        explicit_target: str,
    ) -> ApplyResult:
        approver = (approver or "").strip()
        if not approver:
            raise ApprovalRequired(
                "aplicacao exige aprovacao humana registrada: use --approve e --approver"
            )

        started_at = self.clock()
        started = time.perf_counter()

        current_version = read_version(self.config.version_file)
        before_versions = read_installed_versions(self.config)
        production = read_production_release(self.config.production_release_path)
        rollback_target = production.version if production else current_version

        target_map: dict[str, str] = {}
        for item in plan.items:
            if not item.executable:
                continue
            payload = item.payload or {}
            component = payload.get("component")
            if component:
                target_map[str(component)] = str(payload.get("target_version", ""))

        package_manifest = []
        for item in plan.items:
            for pkg in (item.payload or {}).get("packages", []) or []:
                package_manifest.append(
                    {"name": pkg["name"], "version": pkg.get("current", "")}
                )

        snapshot_id = self._snapshot_id()

        self.audit.append(
            "apply.approval",
            {
                "tenant_id": self.config.tenant_id,
                "approver": approver,
                "note": note,
                "direction": direction,
                "items": len(plan.items),
                "risk": plan.risk,
                "manual_major": bool(manual_major),
                "rollback_target": rollback_target,
            },
        )

        # ---------------- SNAPSHOT OBRIGATORIO (antes de qualquer alteracao)
        try:
            self.snapshots.create(
                snapshot_id,
                version=current_version,
                packages=package_manifest,
                extra={
                    "direction": direction,
                    "target_version": explicit_target or plan.target_version,
                },
            )
        except SnapshotError as exc:
            return self._abort(
                snapshot_id, current_version, direction, rollback_target, str(exc), "create"
            )

        self.audit.append(
            "snapshot.created",
            {
                "tenant_id": self.config.tenant_id,
                "snapshot_id": snapshot_id,
                "version": current_version,
                "direction": direction,
            },
        )

        try:
            self.snapshots.verify(snapshot_id)
        except SnapshotError as exc:
            shutil.rmtree(self.snapshots.snapshots_dir / snapshot_id, ignore_errors=True)
            return self._abort(
                snapshot_id,
                current_version,
                direction,
                rollback_target,
                f"snapshot corrompido: {exc}",
                "verify",
            )

        self.audit.append(
            "snapshot.verified",
            {
                "tenant_id": self.config.tenant_id,
                "snapshot_id": snapshot_id,
                "ok": True,
            },
        )

        fixed_items = [
            {
                "id": i.source_id,
                "kind": i.kind,
                "severity": i.severity,
                "component": i.component,
                "description": i.description,
                "action": i.action,
            }
            for i in plan.items
            if i.executable and i.kind not in NOOP_KINDS
        ]
        reverted_items = [
            {
                "id": i.source_id,
                "kind": i.kind,
                "component": i.component,
                "description": i.description,
            }
            for i in plan.items
            if i.kind in NOOP_KINDS
        ]

        applied: list[str] = []
        checks: list[ModuleCheck] = []

        try:
            for item in plan.items:
                if not item.executable:
                    continue
                self._execute(item)
                applied.append(item.source_id or item.description)
                self.audit.append(
                    "apply.item",
                    {
                        "tenant_id": self.config.tenant_id,
                        "snapshot_id": snapshot_id,
                        "phase": item.phase,
                        "kind": item.kind,
                        "component": item.component,
                        "action": item.action,
                    },
                )

            self.executor.run_smoke()
            self.audit.append(
                "apply.smoke",
                {"tenant_id": self.config.tenant_id, "snapshot_id": snapshot_id, "ok": True},
            )

            snapshot = self._post_health_check(plan)

            checks = self._module_checks(before_versions, target_map)
            failed = [c for c in checks if c.critical and c.status == "falha"]
            if failed:
                raise ApplyFailed(
                    "check critico falhou: "
                    + ", ".join(
                        f"{c.component} (esperado {target_map.get(c.component) or c.version_before or '-'}, "
                        f"obtido {c.version_after or 'ausente'})"
                        for c in failed
                    )
                )

            new_version = self._finalize_version(
                plan, current_version, manual_major, direction, explicit_target
            )

            write_production_release(
                self.config.production_release_path,
                ProductionRelease(
                    version=new_version,
                    installed_at=self.clock(),
                    previous_version=current_version,
                    backup_id=snapshot_id,
                    operation=direction,
                    tenant_id=self.config.tenant_id,
                    snapshot_id=snapshot_id,
                ),
            )
            self.audit.append(
                "production.updated",
                {
                    "tenant_id": self.config.tenant_id,
                    "version": new_version,
                    "previous_version": current_version,
                    "snapshot_id": snapshot_id,
                },
            )

            verdict = (
                VERDICT_SUCCESS
                if all(c.status == "ok" for c in checks)
                else VERDICT_WARNING
            )
            report = build_report(
                tenant_id=self.config.tenant_id,
                operation=direction,
                from_version=current_version,
                to_version=new_version,
                started_at=started_at,
                finished_at=self.clock(),
                duration_seconds=time.perf_counter() - started,
                checks=checks,
                verdict=verdict,
                health=_health_dict(snapshot),
                fixed_items=fixed_items,
                reverted_items=reverted_items,
                applied_items=applied,
                rollback={
                    "executed": False,
                    "reason": "",
                    "result": "",
                    "target_version": rollback_target,
                    "backup_id": snapshot_id,
                    "snapshot_id": snapshot_id,
                },
                backup_id=snapshot_id,
                production_version=new_version,
                rollback_target=rollback_target,
                snapshot_id=snapshot_id,
            )
            report_json, report_md = write_report(
                self.config.report_json_path, self.config.report_md_path, report
            )

            removed = self.snapshots.prune(keep_ids=[snapshot_id])
            if removed:
                self.audit.append(
                    "snapshot.pruned",
                    {
                        "tenant_id": self.config.tenant_id,
                        "removed": removed,
                        "kept": snapshot_id,
                    },
                )

            self.audit.append(
                "apply.success",
                {
                    "tenant_id": self.config.tenant_id,
                    "direction": direction,
                    "previous_version": current_version,
                    "new_version": new_version,
                    "snapshot_id": snapshot_id,
                    "applied": len(applied),
                    "verdict": verdict,
                    "report": str(report_json),
                },
            )
            return ApplyResult(
                status="aplicado",
                previous_version=current_version,
                new_version=new_version,
                backup_id=snapshot_id,
                applied=applied,
                direction=direction,
                verdict=verdict,
                rollback_target=rollback_target,
                report_json=str(report_json),
                report_md=str(report_md),
                snapshot_id=snapshot_id,
            )

        except Exception as exc:  # rollback automatico a partir do snapshot
            self.audit.append(
                "apply.failed",
                {
                    "tenant_id": self.config.tenant_id,
                    "snapshot_id": snapshot_id,
                    "direction": direction,
                    "error": str(exc),
                    "rollback_target": rollback_target,
                },
            )
            rolled_back = True
            rollback_result = "snapshot restaurado com checksums verificados"
            try:
                self.snapshots.restore(snapshot_id)
                if package_manifest and hasattr(self.executor, "rollback_packages"):
                    self.executor.rollback_packages(
                        [(p["name"], p["version"]) for p in package_manifest if p["version"]]
                    )
                self.audit.append(
                    "rollback.done",
                    {
                        "tenant_id": self.config.tenant_id,
                        "snapshot_id": snapshot_id,
                        "reason": str(exc),
                        "target_version": rollback_target,
                    },
                )
            except Exception as rollback_exc:
                rolled_back = False
                rollback_result = f"falha no rollback: {rollback_exc}"
                self.audit.append(
                    "rollback.failed",
                    {
                        "tenant_id": self.config.tenant_id,
                        "snapshot_id": snapshot_id,
                        "error": str(rollback_exc),
                    },
                )

            restored_version = read_version(self.config.version_file)
            report = build_report(
                tenant_id=self.config.tenant_id,
                operation=direction,
                from_version=current_version,
                to_version=current_version,
                started_at=started_at,
                finished_at=self.clock(),
                duration_seconds=time.perf_counter() - started,
                checks=checks,
                verdict=VERDICT_ROLLBACK,
                health={},
                fixed_items=fixed_items,
                reverted_items=reverted_items,
                applied_items=applied,
                rollback={
                    "executed": rolled_back,
                    "reason": str(exc),
                    "result": rollback_result,
                    "target_version": rollback_target,
                    "backup_id": snapshot_id,
                    "snapshot_id": snapshot_id,
                    "restored_version": restored_version,
                },
                backup_id=snapshot_id,
                production_version=rollback_target,
                rollback_target=rollback_target,
                snapshot_id=snapshot_id,
            )
            report_json, report_md = write_report(
                self.config.report_json_path, self.config.report_md_path, report
            )

            return ApplyResult(
                status="revertido",
                previous_version=current_version,
                new_version=current_version,
                backup_id=snapshot_id,
                applied=applied,
                error=str(exc),
                rolled_back=rolled_back,
                direction=direction,
                verdict=VERDICT_ROLLBACK,
                rollback_target=rollback_target,
                report_json=str(report_json),
                report_md=str(report_md),
                snapshot_id=snapshot_id,
            )

    # ------------------------------------------------------------- interfaces

    def apply(
        self, plan, approver: str, note: str = "", manual_major: bool = False
    ) -> ApplyResult:
        return self._install(
            plan,
            approver=approver,
            note=note,
            manual_major=manual_major,
            direction="upgrade",
            explicit_target="",
        )

    def downgrade(
        self,
        target_version: str,
        approver: str,
        note: str = "",
        history: ReleaseHistory | None = None,
    ) -> ApplyResult:
        if not (approver or "").strip():
            raise ApprovalRequired(
                "downgrade exige aprovacao humana registrada: use --approve e --approver"
            )
        history = history or self.history
        current = read_version(self.config.version_file)
        record = history.load(target_version)
        if record is None:
            raise UnknownRelease(
                f"versao {target_version} nao registrada no historico de releases"
            )
        blockers = find_blocking_migrations(history, target_version, current)
        if blockers:
            raise DowngradeBlocked(blocker_message(blockers))

        plan = build_downgrade_plan(
            self.config, target_version, history=history, current_version=current
        )
        return self._install(
            plan,
            approver=approver,
            note=note,
            manual_major=False,
            direction="downgrade",
            explicit_target=target_version,
        )

    def rollback(self, backup_id: str, approver: str) -> ApplyResult:
        approver = (approver or "").strip()
        if not approver:
            raise ApprovalRequired(
                "rollback exige aprovacao humana registrada: use --approve e --approver"
            )
        self.audit.append(
            "rollback.requested",
            {
                "tenant_id": self.config.tenant_id,
                "snapshot_id": backup_id,
                "approver": approver,
            },
        )
        snapshot_dir = self.snapshots.snapshots_dir / backup_id
        if snapshot_dir.exists():
            self.snapshots.restore(backup_id)
        else:
            self.backups.restore(backup_id)
        self.audit.append(
            "rollback.done",
            {"tenant_id": self.config.tenant_id, "snapshot_id": backup_id, "manual": True},
        )
        version = read_version(self.config.version_file)
        return ApplyResult(
            status="revertido",
            previous_version=version,
            new_version=version,
            backup_id=backup_id,
            rolled_back=True,
            verdict=VERDICT_ROLLBACK,
            snapshot_id=backup_id,
        )