"""Controle de acesso baseado em papel, com escopo por tenant."""

from .config import ROLE_PERMS


class PermissionDenied(Exception):
    pass


def role_of(conn, tenant_id, actor):
    row = conn.execute(
        "SELECT role FROM memberships WHERE tenant_id=? AND subject=?",
        (tenant_id, actor),
    ).fetchone()
    return row["role"] if row else None


def perms_of(conn, tenant_id, actor):
    role = role_of(conn, tenant_id, actor)
    return set(ROLE_PERMS.get(role, set()))


def require(conn, tenant_id, actor, perm):
    if perm not in perms_of(conn, tenant_id, actor):
        raise PermissionDenied(
            "ator %s sem permissao %s no tenant %s" % (actor, perm, tenant_id)
        )