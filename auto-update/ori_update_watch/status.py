"""Geracao do update-status.json e regra do banner."""

from __future__ import annotations

import json
from pathlib import Path

from . import semver
from .models import SEVERITIES


def _counts(findings) -> dict[str, int]:
    counts = {name: 0 for name in SEVERITIES}
    counts["total"] = 0
    for finding in findings:
        severity = str(
            finding.get("severity") if isinstance(finding, dict) else finding.severity
        ).lower()
        if severity not in counts:
            severity = "low"
        counts[severity] += 1
        counts["total"] += 1
    return counts


def build_banner(status: dict) -> dict | None:
    """Regra do banner: NUNCA existe quando nao ha atualizacao."""
    if not status.get("update_available"):
        return None
    version = status.get("available_version")
    if not version:
        return None
    counts = status.get("counts") or {}
    total = int(counts.get("total", 0))
    critical = int(counts.get("critical", 0))
    return {
        "show": True,
        "version": version,
        "total": total,
        "critical": critical,
        "message": (
            f"Nova versao {version} disponivel — {total} correcoes ({critical} criticas)"
        ),
        "dismiss_key": f"ori-update-dismissed-{version}",
    }


def build_status(
    current_version: str,
    available_version: str,
    findings,
    generated_at: str,
    changelog_url: str = "",
    tenant_id: str = "global",
    last_check: str | None = None,
) -> dict:
    counts = _counts(findings)
    items = []
    for finding in findings:
        data = finding.to_dict() if hasattr(finding, "to_dict") else dict(finding)
        items.append(
            {
                "id": data.get("id", ""),
                "kind": data.get("kind", ""),
                "severity": data.get("severity", "low"),
                "component": data.get("component", ""),
                "description": data.get("description", ""),
                "fix_available": bool(data.get("fix_available", False)),
                "recommended_action": data.get("recommended_action", ""),
            }
        )

    try:
        update_available = semver.gt(available_version, current_version)
    except ValueError:
        update_available = False

    status = {
        "schema": "ori.update.status/v1",
        "tenant_id": tenant_id,
        "generated_at": generated_at,
        "last_check": last_check or generated_at,
        "current_version": current_version,
        "available_version": available_version,
        "update_available": update_available,
        "changelog_url": changelog_url,
        "counts": counts,
        "items": items,
    }
    status["banner"] = build_banner(status)
    return status


def should_show_banner(status: dict) -> bool:
    return build_banner(status) is not None


def write_status(path: str | Path, status: dict) -> Path:
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    tmp = p.with_suffix(p.suffix + ".tmp")
    tmp.write_text(
        json.dumps(status, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
    )
    tmp.replace(p)
    return p