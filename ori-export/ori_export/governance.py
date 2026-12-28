"""Regras de acesso à exportação: papel, formato, tenant e tetos."""
from __future__ import annotations

from typing import Optional

from .config import ExportPolicy
from .models import Actor, ExportDenied
from .profiles import Profile


def authorize(actor: Actor, profile: Profile, fmt: str, policy: ExportPolicy) -> None:
    if actor is None or not actor.id:
        raise ExportDenied("actor_required", "Ator não informado na requisição de exportação.")
    if not actor.tenant_id:
        raise ExportDenied("tenant_required", "Ator sem tenant_id; exportação multi-tenant exige tenant.")

    min_role = policy.context_min_role.get(profile.key)
    if min_role and policy.level(actor.role) < policy.level(min_role):
        raise ExportDenied(
            "role_not_allowed",
            f"Papel '{actor.role}' não pode exportar o contexto '{profile.key}' "
            f"(mínimo: '{min_role}').",
            {"context": profile.key, "role": actor.role, "min_role": min_role},
        )

    if fmt not in profile.formats:
        raise ExportDenied(
            "unsupported_format_for_context",
            f"Formato '{fmt}' não é permitido no contexto '{profile.key}'.",
            {"context": profile.key, "format": fmt, "allowed": list(profile.formats)},
        )


def check_tenant(actor: Actor, requested_tenant: Optional[str]) -> str:
    target = requested_tenant or actor.tenant_id
    if target != actor.tenant_id:
        raise ExportDenied(
            "cross_tenant_denied",
            "Exportação entre tenants é proibida.",
            {"actor_tenant": actor.tenant_id},
        )
    return target


def sync_cap(profile: Profile, policy: ExportPolicy) -> int:
    cap = policy.async_threshold_rows
    if profile.sync_rows:
        cap = min(cap, profile.sync_rows)
    return int(cap)


def check_row_budget(rows: int, policy: ExportPolicy) -> None:
    if rows > policy.max_export_rows:
        raise ExportDenied(
            "row_limit_exceeded",
            f"A consulta retorna {rows} linhas, acima do teto de {policy.max_export_rows}. "
            "Reduza a janela de tempo ou refine os filtros.",
            {"rows": rows, "max_rows": policy.max_export_rows},
        )