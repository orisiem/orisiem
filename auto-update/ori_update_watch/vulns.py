"""Cruzamento com achados do scanner de vulnerabilidades e falhas conhecidas."""

from __future__ import annotations

import json
from pathlib import Path

from .models import Finding, KIND_BUG, KIND_VULN

OPEN_STATUSES = {"open", "aberto", "aberta", "ativo", "ativa"}


def _is_open(item: dict) -> bool:
    return str(item.get("status", "open")).strip().lower() in OPEN_STATUSES


def load_findings(path: str | Path) -> list[dict]:
    p = Path(path)
    if not p.exists():
        return []
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
    except (ValueError, OSError):
        return []
    items = data.get("findings", []) if isinstance(data, dict) else data
    return [f for f in items if isinstance(f, dict) and _is_open(f)]


def load_known_issues(path: str | Path) -> list[dict]:
    p = Path(path)
    if not p.exists():
        return []
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
    except (ValueError, OSError):
        return []
    items = data.get("issues", []) if isinstance(data, dict) else data
    return [i for i in items if isinstance(i, dict) and _is_open(i)]


def cross_findings(
    components,
    open_findings: list[dict],
    known_issues: list[dict],
) -> list[Finding]:
    """Cada pendencia vira um item normalizado do verificador."""
    known_components = {c.name for c in components}
    findings: list[Finding] = []

    for item in open_findings:
        component = str(item.get("component", "desconhecido"))
        findings.append(
            Finding(
                id=str(item.get("id", f"VULN-{component}")),
                kind=KIND_VULN,
                severity=str(item.get("severity", "medium")).lower(),
                component=component,
                description=str(item.get("title") or item.get("description") or "vulnerabilidade"),
                fix_available=bool(item.get("fix_available", False)),
                recommended_action=str(
                    item.get("recommended_action")
                    or "Aplicar a correcao indicada pelo scanner de vulnerabilidades"
                ),
                source="vuln-scanner",
                payload={
                    "finding_id": item.get("id"),
                    "component_known": component in known_components,
                },
            )
        )

    for issue in known_issues:
        component = str(issue.get("component", "desconhecido"))
        findings.append(
            Finding(
                id=str(issue.get("id", f"KI-{component}")),
                kind=KIND_BUG,
                severity=str(issue.get("severity", "medium")).lower(),
                component=component,
                description=str(issue.get("title") or issue.get("description") or "falha conhecida"),
                fix_available=bool(issue.get("fix_available", False)),
                recommended_action=str(
                    issue.get("recommended_action")
                    or "Aplicar a versao que corrige a falha conhecida"
                ),
                source="known-issues",
                payload={
                    "issue_id": issue.get("id"),
                    "fixed_in": issue.get("fixed_in"),
                },
            )
        )

    return findings