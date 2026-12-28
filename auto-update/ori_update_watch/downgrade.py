"""Plano de downgrade com bloqueio por migracao irreversivel."""

from __future__ import annotations

from . import semver
from .components import CORE, read_installed_versions
from .models import KIND_DOWNGRADE, KIND_REVERTED
from .planner import Plan, PlanItem
from .releases import (
    DowngradeBlocked,
    ReleaseHistory,
    UnknownRelease,
    blocker_message,
    find_blocking_migrations,
)
from .versioning import read_version


def _first_line(text: str, limit: int = 90) -> str:
    stripped = (text or "").strip()
    if not stripped:
        return ""
    return stripped.splitlines()[0][:limit]


def build_downgrade_plan(
    config,
    target_version: str,
    *,
    history: ReleaseHistory | None = None,
    installed_versions: dict | None = None,
    current_version: str | None = None,
) -> Plan:
    """Monta o plano de downgrade. Lista o que sera revertido e bloqueia
    quando houver migracao irreversivel registrada no manifesto.
    """
    history = history if history is not None else ReleaseHistory(config.releases_dir)
    target_version = (target_version or "").strip().lstrip("v")
    record = history.load(target_version)
    if record is None:
        raise UnknownRelease(
            f"versao {target_version or '?'} nao registrada no historico de releases "
            f"em {history.dir}"
        )

    current = current_version or read_version(config.version_file)
    blockers = find_blocking_migrations(history, target_version, current)
    if blockers:
        raise DowngradeBlocked(blocker_message(blockers))

    installed = (
        installed_versions
        if installed_versions is not None
        else read_installed_versions(config)
    )

    items: list[PlanItem] = []
    for comp in record.components:
        name = str(comp.get("name", ""))
        target = str(comp.get("version", ""))
        installed_version = installed.get(name, "")
        if not name or not target or not installed_version:
            continue
        try:
            ahead = semver.gt(installed_version, target)
            level = semver.diff_level(target, installed_version)
        except ValueError:
            continue
        if not ahead:
            continue
        items.append(
            PlanItem(
                phase="downgrade",
                kind=KIND_DOWNGRADE,
                component=name,
                severity="high" if name == CORE else "medium",
                description=(
                    f"Reverter {name} de {installed_version} para {target} ({level})"
                ),
                action=f"Reimplantar {name} na versao {target}",
                est_minutes=1.0,
                reversible=True,
                executable=True,
                source_id=f"DOWN-{name}",
                payload={
                    "component": name,
                    "target_version": target,
                    "deploy": True,
                    "level": level,
                    "downgrade": True,
                },
            )
        )

    for rec in history.all():
        try:
            if not (
                semver.gt(rec.version, target_version)
                and not semver.gt(rec.version, current)
            ):
                continue
        except ValueError:
            continue
        items.append(
            PlanItem(
                phase="downgrade",
                kind=KIND_REVERTED,
                component="release",
                severity="info",
                description=(
                    f"Reverter alteracoes da release {rec.version}: "
                    f"{_first_line(rec.changelog) or 'sem changelog'}"
                ),
                action="Registrar a reversao no CHANGELOG",
                est_minutes=0.1,
                reversible=True,
                executable=False,
                source_id=f"REV-{rec.version}",
                payload={"release": rec.version},
            )
        )

    items.sort(key=lambda i: (0 if i.executable else 1, i.component, i.description))
    return Plan(
        items=items,
        risk="alto",
        estimated_minutes=sum(i.est_minutes for i in items),
        bump=None,
        direction="downgrade",
        target_version=target_version,
    )