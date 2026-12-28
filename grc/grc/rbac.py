"""grc/rbac.py — controle de acesso baseado em papel."""
from .constants import ROLE_PERMISSIONS, ROLES
from .errors import PermissionDenied, ValidationError


def require_role(role):
    if role not in ROLES:
        raise ValidationError("Papel '{}' não é válido. Papéis: {}.".format(role, ", ".join(sorted(ROLES))))


def can(role, permission):
    return permission in ROLE_PERMISSIONS.get(role, frozenset())


def require(role, permission):
    require_role(role)
    if not can(role, permission):
        raise PermissionDenied(
            "O papel '{}' não tem a permissão '{}'.".format(ROLES[role], permission))


def matrix():
    return {r: sorted(p) for r, p in ROLE_PERMISSIONS.items()}