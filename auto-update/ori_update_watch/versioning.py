"""Bump semantico automatico e manutencao de VERSION / CHANGELOG."""

from __future__ import annotations

from datetime import date
from pathlib import Path

from . import semver

PHASE_TITLES = {
    "seguranca": "Seguranca",
    "vulnerabilidade": "Vulnerabilidades",
    "bug": "Corrigido",
    "melhoria": "Melhorado",
    "downgrade": "Revertido",
}

FIX_KINDS = {
    "seguranca",
    "vulnerabilidade",
    "bug",
    "falha",
    "sobrecarga",
    "desatualizado",
}

NO_BUMP_KINDS = {"downgrade", "revertido"}


def compute_bump(items) -> str | None:
    """Patch para correcoes/bugs, minor para componentes novos/mudancas.

    Major NUNCA e automatico. Downgrade nao faz bump.
    """
    for item in items:
        if getattr(item, "kind", "") in NO_BUMP_KINDS:
            continue
        payload = getattr(item, "payload", {}) or {}
        level = str(payload.get("level", "")).lower()
        if getattr(item, "kind", "") == "componente_novo":
            return "minor"
        if level in ("minor", "major"):
            return "minor"
        if getattr(item, "kind", "") == "melhoria":
            return "minor"

    for item in items:
        if getattr(item, "kind", "") in NO_BUMP_KINDS:
            continue
        if getattr(item, "kind", "") in FIX_KINDS:
            return "patch"

    return None


def read_version(path: str | Path, default: str = "0.0.0") -> str:
    p = Path(path)
    if not p.exists():
        return default
    value = p.read_text(encoding="utf-8").strip()
    return value if semver.is_valid(value) else default


def write_version(path: str | Path, version: str) -> None:
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(version.strip() + "\n", encoding="utf-8")


def changelog_entry(new_version: str, items, when: str | None = None) -> str:
    when = when or date.today().isoformat()
    grouped: dict[str, list[str]] = {}
    for item in items:
        phase = getattr(item, "phase", "melhoria")
        grouped.setdefault(phase, []).append(
            f"- [{getattr(item, 'kind', 'item')}] {getattr(item, 'component', '-')}: "
            f"{getattr(item, 'description', '')}"
        )

    lines = [f"## [{new_version}] - {when}", ""]
    for phase in ("seguranca", "vulnerabilidade", "bug", "melhoria", "downgrade"):
        entries = grouped.get(phase)
        if not entries:
            continue
        lines.append(f"### {PHASE_TITLES.get(phase, phase)}")
        lines.extend(entries)
        lines.append("")
    return "\n".join(lines).rstrip() + "\n"


def update_changelog(
    path: str | Path, new_version: str, items, when: str | None = None
) -> str:
    entry = changelog_entry(new_version, items, when)
    p = Path(path)
    existing = p.read_text(encoding="utf-8") if p.exists() else "# Changelog\n"
    lines = existing.splitlines()

    if lines and lines[0].startswith("#"):
        rest = "\n".join(lines[1:]).lstrip("\n")
        new_text = f"{lines[0]}\n\n{entry}\n{rest}"
    else:
        new_text = f"{entry}\n{existing}"

    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(new_text, encoding="utf-8")
    return new_text