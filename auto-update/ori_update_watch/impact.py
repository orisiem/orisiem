"""Analise de impacto pre-instalacao (upgrade e downgrade)."""

from __future__ import annotations

import shutil
from datetime import datetime, timezone
from pathlib import Path

from . import semver
from .components import CORE, read_installed_versions
from .models import KIND_DOWNGRADE, KIND_REVERTED
from .releases import ReleaseHistory, load_release_file
from .versioning import read_version

DEFAULT_DISK_REQUIRED_GB = 2.0
DOWNGRADE_PHASES = (KIND_DOWNGRADE, KIND_REVERTED)


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def disk_free_gb(path: str | Path) -> float:
    try:
        return shutil.disk_usage(str(path)).free / float(1024 ** 3)
    except OSError:
        return 0.0


def service_for(component: str) -> str:
    return f"ori-{component}.service"


def _fixed_items(plan_items, findings) -> list[dict]:
    out: list[dict] = []
    if plan_items is not None:
        for item in plan_items:
            kind = getattr(item, "kind", "")
            if kind in DOWNGRADE_PHASES:
                continue
            out.append(
                {
                    "id": getattr(item, "source_id", ""),
                    "kind": kind,
                    "severity": getattr(item, "severity", ""),
                    "component": getattr(item, "component", ""),
                    "description": getattr(item, "description", ""),
                    "action": getattr(item, "action", ""),
                }
            )
        return out
    for finding in findings or []:
        out.append(
            {
                "id": getattr(finding, "id", ""),
                "kind": getattr(finding, "kind", ""),
                "severity": getattr(finding, "severity", ""),
                "component": getattr(finding, "component", ""),
                "description": getattr(finding, "description", ""),
                "action": getattr(finding, "recommended_action", ""),
            }
        )
    return out


def _reverted_items(plan_items) -> list[dict]:
    out: list[dict] = []
    for item in plan_items or []:
        kind = getattr(item, "kind", "")
        if kind not in DOWNGRADE_PHASES:
            continue
        out.append(
            {
                "id": getattr(item, "source_id", ""),
                "kind": kind,
                "component": getattr(item, "component", ""),
                "description": getattr(item, "description", ""),
            }
        )
    return out


def analyze_impact(
    config,
    target_version: str,
    *,
    current_version: str | None = None,
    installed_versions: dict | None = None,
    findings=None,
    plan_items=None,
    history: ReleaseHistory | None = None,
    disk_free: float | None = None,
    disk_required_gb: float = DEFAULT_DISK_REQUIRED_GB,
    reboot_required: bool = False,
    direction: str | None = None,
) -> dict:
    """Monta a analise de impacto pre-instalacao para `target_version`."""
    installed = (
        dict(installed_versions)
        if installed_versions is not None
        else read_installed_versions(config)
    )
    current = current_version or read_version(config.version_file)
    history = history if history is not None else ReleaseHistory(config.releases_dir)

    record = history.load(target_version)
    if record is None:
        manifest_path = Path(config.release_manifest)
        if manifest_path.exists():
            record = load_release_file(manifest_path)

    target_components = record.components if record else []
    migrations = record.migrations if record else []
    integration = (record.integration_changes if record else {}) or {}
    endpoints = list(integration.get("endpoints", []) or [])
    webhooks = list(integration.get("webhooks", []) or [])

    if direction is None:
        try:
            if semver.gt(target_version, current):
                direction = "upgrade"
            elif semver.gt(current, target_version):
                direction = "downgrade"
            else:
                direction = "nenhuma"
        except ValueError:
            direction = "nenhuma"

    changed: list[dict] = []
    for comp in target_components:
        name = str(comp.get("name", ""))
        to_version = str(comp.get("version", ""))
        from_version = installed.get(name, "")
        if name and from_version != to_version:
            changed.append({"name": name, "from": from_version, "to": to_version})
    changed.sort(key=lambda c: c["name"])

    fixed = _fixed_items(plan_items, findings)
    reverted = _reverted_items(plan_items)

    irreversible = [m for m in migrations if m.irreversible]
    critical_fixed = [i for i in fixed if i.get("severity") == "critical"]

    reasons: list[str] = []
    if irreversible:
        level = "alto"
        reasons.append(
            "migracao irreversivel registrada no manifesto: "
            + ", ".join(m.id for m in irreversible)
        )
    elif direction == "downgrade":
        level = "alto"
        reasons.append(
            "downgrade reverte componentes e nao possui reversao automatica de esquema"
        )
    elif critical_fixed:
        level = "alto"
        reasons.append(f"{len(critical_fixed)} itens criticos serao aplicados")
    elif migrations:
        level = "medio"
        reasons.append("migracao de dados reversivel incluida")
    elif changed:
        level = "medio" if len(changed) > 5 else "baixo"
        reasons.append(f"{len(changed)} componentes serao alterados")
    else:
        level = "baixo"
        reasons.append("nenhum componente alterado")

    if reboot_required:
        reasons.append("reinicio do host necessario apos a instalacao")

    services = sorted({service_for(c["name"]) for c in changed})
    if migrations and service_for(CORE) not in services:
        services = sorted(set(services) | {service_for(CORE)})

    downtime = 0.0
    if changed:
        downtime += 0.5 * len(changed)
    if migrations:
        downtime += 5.0
    if reboot_required:
        downtime += 3.0

    free = disk_free if disk_free is not None else disk_free_gb(config.root)
    preconditions = [
        {
            "name": "espaco_em_disco",
            "ok": free >= disk_required_gb,
            "detail": (
                f"{free:.1f} GiB livres; minimo recomendado {disk_required_gb:.1f} GiB"
            ),
        },
        {
            "name": "backup",
            "ok": True,
            "detail": "backup com manifesto e checksums e criado antes da aplicacao",
        },
        {
            "name": "aprovacao_humana",
            "ok": True,
            "detail": "obrigatoria: apply/downgrade --approve --approver <nome>",
        },
        {
            "name": "reinicio",
            "ok": True,
            "detail": (
                "reinicio do host necessario apos a instalacao"
                if reboot_required
                else "nao requer reinicio do host"
            ),
        },
    ]

    blockers: list[dict] = []
    if direction == "downgrade":
        for migration in irreversible:
            blockers.append(
                {
                    "id": migration.id,
                    "description": migration.description,
                    "reason": "migracao irreversivel impede o downgrade",
                }
            )

    return {
        "schema": "ori.impact/v1",
        "generated_at": _now(),
        "tenant_id": getattr(config, "tenant_id", "global"),
        "target_version": target_version,
        "current_version": current,
        "direction": direction,
        "changes": {
            "components": changed,
            "modules_affected": [c["name"] for c in changed if c["name"] != CORE],
            "items_fixed": fixed,
            "items_reverted": reverted,
            "migrations": [m.to_dict() for m in migrations],
        },
        "operational": {
            "restart_services": services,
            "downtime_minutes": round(downtime, 1),
            "recommended_window": (
                "janela de manutencao com baixa ingestao (ex.: 02:00-04:00, "
                "fora do horario de pico dos tenants)"
            ),
        },
        "data": {
            "migrations": bool(migrations),
            "reversible": not bool(irreversible),
            "details": [
                {
                    "id": m.id,
                    "irreversible": m.irreversible,
                    "description": m.description,
                }
                for m in migrations
            ],
        },
        "integrations": {
            "endpoints": endpoints,
            "webhooks": webhooks,
            "breaking": bool(endpoints or webhooks),
        },
        "risk": {"level": level, "justification": "; ".join(reasons)},
        "preconditions": preconditions,
        "blocked": bool(blockers),
        "blockers": blockers,
    }


def render_impact_text(report: dict) -> str:
    """Saida em texto da analise de impacto."""
    lines = [
        f"ANALISE DE IMPACTO - alvo {report.get('target_version')} "
        f"(atual {report.get('current_version')})",
        f"Direcao ............: {report.get('direction')}",
        f"Risco ..............: {report.get('risk', {}).get('level')} "
        f"- {report.get('risk', {}).get('justification')}",
        "",
        f"Componentes afetados ({len(report.get('changes', {}).get('components', []))}):",
    ]
    for comp in report.get("changes", {}).get("components", []):
        lines.append(f"  - {comp['name']}: {comp['from'] or 'ausente'} -> {comp['to']}")

    fixed = report.get("changes", {}).get("items_fixed", [])
    lines.append("")
    lines.append(f"Itens corrigidos ({len(fixed)}):")
    for item in fixed:
        lines.append(
            f"  - [{item.get('kind')}/{item.get('severity')}] "
            f"{item.get('component')}: {item.get('description')}"
        )

    reverted = report.get("changes", {}).get("items_reverted", [])
    if reverted:
        lines.append("")
        lines.append(f"Itens revertidos ({len(reverted)}):")
        for item in reverted:
            lines.append(f"  - {item.get('component')}: {item.get('description')}")

    operational = report.get("operational", {})
    lines.append("")
    lines.append("Servicos a reiniciar:")
    for service in operational.get("restart_services", []):
        lines.append(f"  - {service}")
    lines.append(
        f"Indisponibilidade estimada: {operational.get('downtime_minutes')} min"
    )
    lines.append(f"Janela recomendada: {operational.get('recommended_window')}")

    data = report.get("data", {})
    lines.append("")
    lines.append(
        f"Dados: migracoes={'sim' if data.get('migrations') else 'nao'}, "
        f"reversivel={'sim' if data.get('reversible') else 'nao'}"
    )

    integrations = report.get("integrations", {})
    lines.append(
        "Integracoes: endpoints="
        + (", ".join(integrations.get("endpoints", [])) or "nenhum")
        + " | webhooks="
        + (", ".join(integrations.get("webhooks", [])) or "nenhum")
    )

    lines.append("")
    lines.append("Pre-condicoes:")
    for pre in report.get("preconditions", []):
        state = "ok" if pre.get("ok") else "pendente"
        lines.append(f"  - {pre.get('name')}: {state} ({pre.get('detail')})")

    if report.get("blocked"):
        lines.append("")
        lines.append("BLOQUEADO:")
        for blocker in report.get("blockers", []):
            lines.append(f"  - {blocker.get('id')}: {blocker.get('description')}")

    return "\n".join(lines) + "\n"