"""Configuracao do verificador de atualizacoes."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path


@dataclass
class Thresholds:
    cpu_percent: float = 85.0
    mem_percent: float = 85.0
    disk_percent: float = 85.0
    ingest_queue: int = 1000
    pipeline_latency_ms: float = 500.0
    eps_min: float = 50.0
    quarantine_events: int = 50


@dataclass
class Config:
    root: Path
    var_dir: Path
    modulos_dir: Path
    release_manifest: Path
    known_issues: Path
    findings: Path
    status_path: Path
    version_file: Path
    changelog_path: Path
    audit_path: Path
    backups_dir: Path
    staging_dir: Path
    releases_dir: Path
    production_release_path: Path
    report_json_path: Path
    report_md_path: Path
    snapshots_dir: Path
    thresholds: Thresholds = field(default_factory=Thresholds)
    tenant_id: str = "global"
    release_manifest_url: str = ""
    changelog_url: str = ""
    smoke_commands: list[str] = field(default_factory=list)
    backup_paths: list[str] = field(
        default_factory=lambda: [
            "VERSION",
            "CHANGELOG.md",
            "modulos",
            "core",
            "var/production-release.json",
        ]
    )
    snapshot_targets: list[str] = field(default_factory=list)
    snapshot_keep_min: int = 3
    snapshot_space_factor: float = 1.2
    snapshot_min_free_mb: float = 0.0
    runtime_state_path: Path | None = None

    @classmethod
    def default(cls, root: str | Path = "/opt/ori-siem") -> "Config":
        root = Path(root)
        return cls(
            root=root,
            var_dir=root / "var",
            modulos_dir=root / "modulos",
            release_manifest=root / "release-manifest.json",
            known_issues=root / "known-issues.json",
            findings=root / "var" / "vuln-findings.json",
            status_path=root / "var" / "www" / "update-status.json",
            version_file=root / "VERSION",
            changelog_path=root / "CHANGELOG.md",
            audit_path=root / "var" / "audit" / "update-audit.jsonl",
            backups_dir=root / "var" / "backups",
            staging_dir=root / "var" / "staging",
            releases_dir=root / "releases",
            production_release_path=root / "var" / "production-release.json",
            report_json_path=root / "var" / "reports" / "relatorio-instalacao.json",
            report_md_path=root / "var" / "reports" / "relatorio-instalacao.md",
            snapshots_dir=root / "var" / "snapshots",
            runtime_state_path=root / "var" / "runtime" / "pipeline.json",
        )

    @classmethod
    def load(cls, path: str | Path) -> "Config":
        data = json.loads(Path(path).read_text(encoding="utf-8"))
        root = Path(data.get("root", "/opt/ori-siem"))
        cfg = cls.default(root)

        for key in ("tenant_id", "release_manifest_url", "changelog_url"):
            if key in data:
                setattr(cfg, key, data[key])

        path_keys = (
            "var_dir",
            "modulos_dir",
            "release_manifest",
            "known_issues",
            "findings",
            "status_path",
            "version_file",
            "changelog_path",
            "audit_path",
            "backups_dir",
            "staging_dir",
            "releases_dir",
            "production_release_path",
            "report_json_path",
            "report_md_path",
            "snapshots_dir",
            "runtime_state_path",
        )
        for key in path_keys:
            if key in data and data[key]:
                p = Path(data[key])
                setattr(cfg, key, p if p.is_absolute() else root / p)

        for key, value in (data.get("thresholds") or {}).items():
            if hasattr(cfg.thresholds, key):
                setattr(cfg.thresholds, key, value)

        if "smoke_commands" in data:
            cfg.smoke_commands = list(data["smoke_commands"])
        if "backup_paths" in data:
            cfg.backup_paths = list(data["backup_paths"])
        if "snapshot_targets" in data:
            cfg.snapshot_targets = list(data["snapshot_targets"])
        for key in ("snapshot_keep_min", "snapshot_space_factor", "snapshot_min_free_mb"):
            if key in data:
                setattr(cfg, key, data[key])
        return cfg