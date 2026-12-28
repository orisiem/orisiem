"""RBAC da remediacao: papeis, permissoes e separacao de funcoes.

Regras:
- somente `approver` ou `admin` aprovam plano ou mitigacao;
- quem criou o plano nao aprova o proprio plano (separacao de funcoes);
- somente `operator` ou `admin` executam;
- `viewer` so le.

Nota de implementacao: `Permission` e um enum que herda de `str`. Em Python
3.11+, `str(membro)` devolve o nome qualificado ("Permission.PLAN_APPROVE") e
nao o valor ("plano.aprovar"). Por isso toda conversao passa por
`coerce_permission`/`coerce_role`, que aceitam o membro do enum ou o texto do
valor — nunca se aplica `str()` a um membro do enum.
"""
from __future__ import annotations

import enum

from .models import Role


class Permission(str, enum.Enum):
    PLAN_VIEW = "plano.ver"
    PLAN_CREATE = "plano.criar"
    PLAN_APPROVE = "plano.aprovar"
    PLAN_EXECUTE = "plano.executar"
    PLAN_ROLLBACK = "plano.reverter"
    PLAN_CANCEL = "plano.cancelar"
    MITIGATION_CREATE = "mitigacao.criar"
    MITIGATION_APPROVE = "mitigacao.aprovar"
    CATALOG_MANAGE = "catalogo.gerenciar"
    HOST_MANAGE = "host.gerenciar"
    AUDIT_READ = "auditoria.ler"


ROLE_PERMISSIONS = {
    Role.VIEWER: {
        Permission.PLAN_VIEW, Permission.AUDIT_READ,
    },
    Role.OPERATOR: {
        Permission.PLAN_VIEW, Permission.AUDIT_READ,
        Permission.PLAN_CREATE, Permission.PLAN_EXECUTE,
        Permission.PLAN_CANCEL, Permission.PLAN_ROLLBACK,
        Permission.MITIGATION_CREATE, Permission.HOST_MANAGE,
    },
    Role.APPROVER: {
        Permission.PLAN_VIEW, Permission.AUDIT_READ,
        Permission.PLAN_APPROVE, Permission.MITIGATION_APPROVE,
    },
    Role.ADMIN: set(Permission),
}


class AccessDenied(Exception):
    pass


def _enum_value(obj):
    """Extrai o valor textual de um membro de enum ou de uma string comum."""
    if isinstance(obj, enum.Enum):
        return obj.value
    return str(obj).strip()


def coerce_role(role) -> Role:
    """Aceita Role ou o texto do valor ('approver', 'operator', ...)."""
    if isinstance(role, Role):
        return role
    try:
        return Role(_enum_value(role))
    except ValueError as exc:
        raise AccessDenied(f"papel desconhecido: {role!r}") from exc


def coerce_permission(permission) -> Permission:
    """Aceita Permission ou o texto do valor ('plano.aprovar', ...).

    Nao chama `str()` em membro do enum: usa `.value`.
    """
    if isinstance(permission, Permission):
        return permission
    try:
        return Permission(_enum_value(permission))
    except ValueError as exc:
        raise AccessDenied(f"permissao desconhecida: {permission!r}") from exc


def permissions_for(role) -> set:
    return set(ROLE_PERMISSIONS[coerce_role(role)])


def can(role, permission) -> bool:
    perm = coerce_permission(permission)
    return perm in ROLE_PERMISSIONS[coerce_role(role)]


def require(role, permission) -> None:
    perm = coerce_permission(permission)
    resolved = coerce_role(role)
    if perm not in ROLE_PERMISSIONS[resolved]:
        raise AccessDenied(
            f"papel {resolved.value} nao tem permissao {perm.value}")


def check_separation(creator: str, approver: str) -> bool:
    """True quando aprovador e criador sao pessoas diferentes."""
    return bool(approver) and approver.strip().lower() != (creator or "").strip().lower()


def can_execute_plan(role, creator: str, executor: str, status: str) -> tuple[bool, str]:
    """Valida o par papel+separacao antes da execucao."""
    if not can(role, Permission.PLAN_EXECUTE):
        return False, "papel sem permissao plano.executar"
    if status != "aprovado":
        return False, f"plano em estado {status} nao pode ser executado"
    if not check_separation(creator, executor):
        return False, "separacao de funcoes: criador do plano nao executa"
    return True, ""