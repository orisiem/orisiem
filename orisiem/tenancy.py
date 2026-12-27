"""RBAC e autenticacao por chave de API."""
from __future__ import annotations

import hmac
from dataclasses import dataclass

from .errors import ConfigError

ROLE_PERMISSIONS: dict[str, frozenset[str]] = {
    "admin": frozenset({"ingest", "read", "case:write", "admin"}),
    "analyst": frozenset({"read", "case:write"}),
    "viewer": frozenset({"read"}),
    "collector": frozenset({"ingest"}),
}


@dataclass(frozen=True, slots=True)
class Principal:
    """Identidade autenticada: quem, de qual tenant e com qual papel."""

    subject: str
    tenant_id: str
    role: str

    def can(self, permission: str) -> bool:
        """True se o papel tem a permissao pedida."""
        return permission in ROLE_PERMISSIONS.get(self.role, frozenset())


def parse_api_keys(spec: str) -> dict[str, Principal]:
    """Interpreta 'chave:tenant:papel;chave:tenant:papel'."""
    principals: dict[str, Principal] = {}
    for item in spec.split(";"):
        item = item.strip()
        if not item:
            continue
        parts = [p.strip() for p in item.split(":")]
        if len(parts) != 3:
            raise ConfigError(f"entrada invalida em ORI_API_KEYS: {item!r}")
        key, tenant, role = parts
        if role not in ROLE_PERMISSIONS:
            raise ConfigError(f"papel desconhecido: {role!r}")
        if len(key) < 8:
            raise ConfigError("chave de API curta demais (minimo 8 caracteres)")
        principals[key] = Principal(subject=f"key:{key[:4]}...", tenant_id=tenant, role=role)
    return principals


def lookup(principals: dict[str, Principal], key: str) -> Principal | None:
    """Busca em tempo constante (nao vaza o prefixo por temporizacao)."""
    found: Principal | None = None
    for candidate, principal in principals.items():
        if hmac.compare_digest(candidate, key):
            found = principal
    return found
