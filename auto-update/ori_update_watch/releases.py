"""Historico de releases arquivadas, migracoes e bloqueio de downgrade."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from . import semver


class UnknownRelease(Exception):
    """Versao solicitada nao existe no historico de releases."""


class DowngradeBlocked(Exception):
    """Downgrade bloqueado por migracao irreversivel."""


@dataclass
class Migration:
    id: str
    irreversible: bool = False
    description: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "irreversible": self.irreversible,
            "description": self.description,
        }


@dataclass
class ReleaseRecord:
    version: str
    released_at: str = ""
    changelog: str = ""
    schema_version: str = ""
    components: list[dict[str, Any]] = field(default_factory=list)
    migrations: list[Migration] = field(default_factory=list)
    integration_changes: dict[str, Any] = field(default_factory=dict)
    source: str = ""

    @property
    def irreversible_migrations(self) -> list[Migration]:
        return [m for m in self.migrations if m.irreversible]

    def component_version(self, name: str) -> str:
        for comp in self.components:
            if comp.get("name") == name:
                return str(comp.get("version", ""))
        return ""


def record_from_dict(data: dict, source: str = "") -> ReleaseRecord:
    migrations: list[Migration] = []
    for raw in data.get("migrations", []) or []:
        if not isinstance(raw, dict):
            continue
        migrations.append(
            Migration(
                id=str(raw.get("id", "")),
                irreversible=bool(raw.get("irreversible", False)),
                description=str(raw.get("description", "")),
            )
        )
    return ReleaseRecord(
        version=str(data.get("release", data.get("version", ""))).strip().lstrip("v"),
        released_at=str(data.get("released_at", "")),
        changelog=str(data.get("changelog", "")),
        schema_version=str(data.get("schema_version", "")),
        components=list(data.get("components", []) or []),
        migrations=migrations,
        integration_changes=dict(data.get("integration_changes", {}) or {}),
        source=source,
    )


def load_release_file(path: str | Path) -> ReleaseRecord | None:
    p = Path(path)
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
    except (ValueError, OSError):
        return None
    if not isinstance(data, dict) or not data.get("release"):
        return None
    return record_from_dict(data, str(p))


class ReleaseHistory:
    """Le manifests arquivados em releases/<versao>/release-manifest.json
    ou em arquivos soltos releases/<versao>.json.
    """

    def __init__(self, releases_dir: str | Path) -> None:
        self.dir = Path(releases_dir)

    def _files(self) -> list[Path]:
        if not self.dir.exists():
            return []
        out: list[Path] = []
        for entry in sorted(self.dir.iterdir()):
            if entry.is_dir():
                manifest = entry / "release-manifest.json"
                if manifest.exists():
                    out.append(manifest)
            elif entry.is_file() and entry.suffix == ".json":
                out.append(entry)
        return out

    def all(self) -> list[ReleaseRecord]:
        records: dict[str, ReleaseRecord] = {}
        for path in self._files():
            rec = load_release_file(path)
            if rec is None or not semver.is_valid(rec.version):
                continue
            records[rec.version] = rec
        return [records[v] for v in sorted(records, key=semver.parse)]

    def load(self, version: str) -> ReleaseRecord | None:
        wanted = (version or "").strip().lstrip("v")
        if not wanted:
            return None
        for rec in self.all():
            if rec.version == wanted:
                return rec
        return None

    def versions(self) -> list[str]:
        return [rec.version for rec in self.all()]


def find_blocking_migrations(
    history: ReleaseHistory, target_version: str, current_version: str
) -> list[tuple[str, Migration]]:
    """Migracoes irreversiveis introduzidas entre a versao alvo (exclusiva)
    e a versao atual (inclusiva). Sao exatamente as que impedem o downgrade.
    """
    blockers: list[tuple[str, Migration]] = []
    try:
        for rec in history.all():
            if semver.gt(rec.version, target_version) and not semver.gt(
                rec.version, current_version
            ):
                for migration in rec.irreversible_migrations:
                    blockers.append((rec.version, migration))
    except ValueError:
        return blockers
    return blockers


def blocker_message(blockers: list[tuple[str, Migration]]) -> str:
    parts = [
        f"{migration.id} (release {version}): "
        f"{migration.description or 'migracao irreversivel de esquema'}"
        for version, migration in blockers
    ]
    return (
        "downgrade bloqueado por migracao irreversivel de esquema: "
        + "; ".join(parts)
        + ". Restaure um backup anterior a essas releases ou aplique uma versao "
        "que inclua a migracao reversa."
    )