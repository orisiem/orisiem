"""Manifesto de release e comparacao dos 22 modulos + nucleo."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path

from . import semver

CORE = "core"

MODULE_NAMES: tuple[str, ...] = (
    "ingest",
    "parser",
    "normalizer",
    "correlator",
    "detector",
    "alerting",
    "case_manager",
    "threat_intel",
    "vuln_scanner",
    "asset_inventory",
    "identity",
    "retention",
    "exporter",
    "reporting",
    "dashboard_api",
    "tenant_guard",
    "crypto",
    "audit_chain",
    "scheduler",
    "connector_bridge",
    "quarantine",
    "health_probe",
)

ALL_COMPONENTS: tuple[str, ...] = (CORE,) + MODULE_NAMES


@dataclass
class ReleaseComponent:
    name: str
    version: str
    sha256: str = ""
    kind: str = "module"


@dataclass
class ReleaseManifest:
    release: str
    released_at: str = ""
    changelog: str = ""
    components: list[ReleaseComponent] = field(default_factory=list)

    def by_name(self) -> dict[str, ReleaseComponent]:
        return {c.name: c for c in self.components}

    @classmethod
    def load(cls, path: str | Path) -> "ReleaseManifest":
        data = json.loads(Path(path).read_text(encoding="utf-8"))
        comps = [
            ReleaseComponent(
                name=c["name"],
                version=c["version"],
                sha256=c.get("sha256", ""),
                kind=c.get("kind", "module"),
            )
            for c in data.get("components", [])
        ]
        return cls(
            release=data.get("release", "0.0.0"),
            released_at=data.get("released_at", ""),
            changelog=data.get("changelog", ""),
            components=comps,
        )


@dataclass
class ComponentState:
    name: str
    installed: str
    target: str
    status: str  # atualizado | desatualizado | ausente | a_frente | desconhecido

    def to_dict(self) -> dict[str, str]:
        return {
            "name": self.name,
            "installed": self.installed,
            "target": self.target,
            "status": self.status,
        }


def _read_version_file(path: Path) -> str:
    try:
        return path.read_text(encoding="utf-8").strip()
    except OSError:
        return ""


def _core_version(root: Path) -> str:
    """Versao instalada do nucleo.

    O nucleo pode estar disposto em dois arranjos:
      - core/core/VERSION  (diretorio do componente, espelhando modulos/<nome>)
      - core/VERSION       (bundle da arvore do nucleo)
    Vale o arquivo mais recente; se apenas um existir, ele e usado.
    """
    best_value = ""
    best_mtime = -1.0
    candidates = (root / "core" / "core" / "VERSION", root / "core" / "VERSION")
    for candidate in candidates:
        value = _read_version_file(candidate)
        if not value:
            continue
        try:
            mtime = candidate.stat().st_mtime
        except OSError:
            mtime = 0.0
        if mtime >= best_mtime:
            best_mtime = mtime
            best_value = value
    return best_value


def read_installed_versions(config) -> dict[str, str]:
    versions: dict[str, str] = {}
    root = Path(config.root)

    core_version = _core_version(root)
    if core_version:
        versions[CORE] = core_version

    for name in MODULE_NAMES:
        f = Path(config.modulos_dir) / name / "VERSION"
        value = _read_version_file(f)
        if value:
            versions[name] = value

    manifest = root / "installed-manifest.json"
    if manifest.exists():
        try:
            data = json.loads(manifest.read_text(encoding="utf-8"))
            for comp in data.get("components", []):
                versions.setdefault(comp["name"], comp["version"])
        except (ValueError, KeyError, TypeError, OSError):
            pass

    return versions


def compare_components(
    installed: dict[str, str],
    manifest: ReleaseManifest,
) -> list[ComponentState]:
    states: list[ComponentState] = []
    for comp in manifest.components:
        inst = installed.get(comp.name, "")
        if not inst:
            status = "ausente"
        else:
            try:
                cmp_value = semver.compare(inst, comp.version)
            except ValueError:
                status = "desconhecido"
            else:
                if cmp_value == 0:
                    status = "atualizado"
                elif cmp_value < 0:
                    status = "desatualizado"
                else:
                    status = "a_frente"
        states.append(
            ComponentState(
                name=comp.name,
                installed=inst,
                target=comp.version,
                status=status,
            )
        )
    return states