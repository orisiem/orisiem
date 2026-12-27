"""Multi-tenancy e IAM avançado do ORI SIEM (código original).

Modelo de segurança (deny-by-default):

* todo registro operacional pertence a exatamente um ``tenant_id`` e a um
  ``environment``; consultas sem contexto de tenant são recusadas;
* especialistas são administrados centralmente, mas recebem atribuições
  (assignments) com escopo explícito de tenant/ambiente e validade;
* autorização combina RBAC (papéis/permissões) e ABAC (atributos do
  sujeito, recurso e contexto: MFA, rede, horário, sensibilidade,
  finalidade e break-glass);
* ``platform_admin`` administra a plataforma e **não** lê dados de cliente
  por padrão (separação de funções); acesso emergencial exige break-glass
  temporário, justificado, aprovado e auditado;
* cada tenant tem chave derivada própria para assinatura/selo de registros;
  em produção a chave-mestra deve viver em KMS/HSM, nunca no código;
* OIDC/SAML são interfaces de federação: este módulo valida claims já
  verificadas pela camada de protocolo (assinatura/JWKS/XML-DSig ficam no
  provedor de identidade/biblioteca especializada) e transforma a sessão
  em principal interno com MFA, expiração e revogação;
* auditoria é append-only em memória no MVP, encadeada por hash.

Somente biblioteca padrão e dados sintéticos. Isto é a base de controle do
MVP local; produção exige persistência transacional, RLS/índices compostos
``(tenant_id, ...)`` em todos os stores, KMS/HSM e revisão de segurança.
"""
from __future__ import annotations

import base64
import copy
import hashlib
import hmac
import json
import re
import secrets
import uuid
from dataclasses import dataclass, field, replace as _dc_replace
from datetime import datetime, timedelta, timezone
from typing import Any, Iterable, Mapping, Protocol

__all__ = [
    "ROLES", "ROLE_PERMISSIONS", "AuditLog", "AuthorizationError",
    "BreakGlassGrant", "Decision", "FederatedClaims", "IdentityProvider",
    "OidcClaimsAdapter", "PolicyEngine", "Principal", "RoleAssignment",
    "SamlClaimsAdapter", "Session", "SessionManager", "Tenant",
    "TenantContext", "TenantEnvironment", "TenantKeyring", "TenantStore",
    "TenantUser", "TenancyError", "assignments_from_claims",
    "normalize_tenant_id",
]

_ID_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{1,62}$")


class TenancyError(ValueError):
    """Erro de configuração/uso de tenant, identidade ou escopo."""


class AuthorizationError(PermissionError):
    """Acesso negado pela política RBAC+ABAC (deny-by-default)."""


def _now(value: datetime | None = None) -> datetime:
    """Relógio UTC ciente de fuso (injetável para testes)."""
    dt = value or datetime.now(timezone.utc)
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def normalize_tenant_id(value: str) -> str:
    """Normaliza e valida id de tenant/ambiente (slug seguro, sem wildcard)."""
    text = str(value or "").strip().lower()
    if not _ID_RE.match(text) or text in {"*", "all", "todos", "global"}:
        raise TenancyError(f"tenant_id/ambiente inválido: {value!r}")
    return text


# --------------------------------------------------------------------- papéis
# Permissões no formato recurso:ação. "*" só existe para administração da
# plataforma e nunca concede, sozinho, leitura de dados de tenant: o motor
# exige escopo de tenant para qualquer permissão de dados.
ROLE_PERMISSIONS: dict[str, frozenset[str]] = {
    "platform_admin": frozenset({
        "platform:manage", "tenant:create", "tenant:suspend",
        "identity:manage", "policy:manage", "audit:read_platform",
        "break_glass:request",
    }),
    "tenant_admin": frozenset({
        "tenant:manage", "identity:manage_tenant", "events:read",
        "alerts:read", "alerts:write", "cases:read", "cases:write",
        "cti:read", "cti:write", "vulns:read", "vulns:write",
        "dashboards:read", "dashboards:write", "soar:approve",
        "audit:read_tenant", "keys:rotate",
    }),
    "soc_manager": frozenset({
        "events:read", "alerts:read", "alerts:write", "cases:read",
        "cases:write", "cti:read", "vulns:read", "dashboards:read",
        "dashboards:write", "soar:approve", "audit:read_tenant",
    }),
    "analyst_n1": frozenset({
        "events:read", "alerts:read", "alerts:triage", "cases:read",
        "cases:comment", "cti:read", "vulns:read", "dashboards:read",
    }),
    "analyst_n2": frozenset({
        "events:read", "alerts:read", "alerts:write", "cases:read",
        "cases:write", "cti:read", "vulns:read", "dashboards:read",
        "soar:execute_dry_run",
    }),
    "analyst_n3": frozenset({
        "events:read", "alerts:read", "alerts:write", "cases:read",
        "cases:write", "cti:read", "cti:write", "vulns:read",
        "vulns:write", "dashboards:read", "soar:execute",
        "soar:approve",
    }),
    "cti_analyst": frozenset({
        "events:read", "alerts:read", "cases:read", "cti:read",
        "cti:write", "vulns:read", "dashboards:read",
    }),
    "auditor": frozenset({
        "alerts:read", "cases:read", "cti:read", "vulns:read",
        "dashboards:read", "audit:read_tenant",
    }),
    "client_readonly": frozenset({
        "alerts:read", "cases:read", "vulns:read", "dashboards:read",
    }),
    "ingest_service": frozenset({"events:ingest"}),
}
ROLES = tuple(ROLE_PERMISSIONS)
_RESTRICTED_SENSITIVITY = frozenset({
    "restricted", "sigiloso", "confidential", "confidencial",
    "secret", "secreto"})
_DATA_PERMISSIONS = frozenset(
    p for perms in ROLE_PERMISSIONS.values() for p in perms
    if p.split(":", 1)[0] in {
        "events", "alerts", "cases", "cti", "vulns", "dashboards", "soar"}
)


@dataclass(frozen=True)
class Tenant:
    """Cliente isolado: identidade, estado, ambientes e política própria."""

    tenant_id: str
    name: str
    environments: tuple[str, ...] = ("prod",)
    status: str = "active"  # active | suspended | offboarding
    data_residency: str = "br"
    retention_days: int = 365
    require_mfa: bool = True
    allowed_networks: tuple[str, ...] = ()  # vazio = sem restrição no MVP

    def __post_init__(self) -> None:
        """Valida slug, ambientes e estado na criação."""
        object.__setattr__(self, "tenant_id", normalize_tenant_id(self.tenant_id))
        envs = tuple(normalize_tenant_id(e) for e in self.environments)
        if not envs or len(set(envs)) != len(envs):
            raise TenancyError("tenant precisa de ambientes únicos")
        object.__setattr__(self, "environments", envs)
        if self.status not in {"active", "suspended", "offboarding"}:
            raise TenancyError(f"status de tenant inválido: {self.status!r}")
        if self.retention_days < 1:
            raise TenancyError("retention_days deve ser positivo")
        if not str(self.name).strip():
            raise TenancyError("tenant precisa de nome")
        networks = tuple(str(n).strip() for n in self.allowed_networks)
        if any(not n for n in networks):
            raise TenancyError("allowed_networks não aceita entrada vazia")
        object.__setattr__(self, "allowed_networks", networks)


@dataclass(frozen=True)
class TenantEnvironment:
    """Escopo concreto de dados: um tenant + um ambiente."""

    tenant_id: str
    environment: str = "prod"

    def __post_init__(self) -> None:
        """Normaliza tenant e ambiente."""
        object.__setattr__(self, "tenant_id", normalize_tenant_id(self.tenant_id))
        object.__setattr__(self, "environment", normalize_tenant_id(self.environment))

    @property
    def key(self) -> str:
        """Chave de partição ``tenant/ambiente``."""
        return f"{self.tenant_id}/{self.environment}"


# Compatibilidade de leitura: contexto é o escopo de dados.
TenantContext = TenantEnvironment


@dataclass
class TenantUser:
    """Especialista/usuário administrado centralmente (identidade global)."""

    user_id: str
    display_name: str
    email: str = ""
    status: str = "active"  # active | disabled
    mfa_enrolled: bool = False
    attributes: dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        """Valida identidade mínima e estado."""
        if not str(self.user_id).strip():
            raise TenancyError("user_id é obrigatório")
        self.user_id = str(self.user_id).strip()
        if self.status not in {"active", "disabled"}:
            raise TenancyError(f"status de usuário inválido: {self.status!r}")


@dataclass(frozen=True)
class RoleAssignment:
    """Papel concedido a um usuário num escopo explícito e com validade."""

    user_id: str
    role: str
    tenant_id: str | None = None       # None só p/ platform_admin
    environments: tuple[str, ...] = ()  # vazio = todos os ambientes do tenant
    expires_at: datetime | None = None
    granted_by: str = ""
    reason: str = ""

    def __post_init__(self) -> None:
        """Impede papel de dados sem tenant e platform_admin com tenant."""
        if not str(self.user_id).strip():
            raise TenancyError("atribuição exige user_id")
        object.__setattr__(self, "user_id", str(self.user_id).strip())
        if self.role not in ROLE_PERMISSIONS:
            raise TenancyError(f"papel desconhecido: {self.role!r}")
        if self.expires_at is not None and not isinstance(
                self.expires_at, datetime):
            raise TenancyError("expires_at deve ser datetime")
        if self.role == "platform_admin":
            if self.tenant_id is not None:
                raise TenancyError("platform_admin é global, sem tenant")
        else:
            if self.tenant_id is None:
                raise TenancyError(f"papel {self.role} exige tenant_id")
            object.__setattr__(self, "tenant_id",
                               normalize_tenant_id(self.tenant_id))
        envs = tuple(dict.fromkeys(
            normalize_tenant_id(e) for e in self.environments))
        object.__setattr__(self, "environments", envs)

    def active_at(self, moment: datetime) -> bool:
        """Verdadeiro se a concessão não expirou no instante dado."""
        return self.expires_at is None or _now(moment) < _now(self.expires_at)

    def covers(self, scope: TenantEnvironment | None) -> bool:
        """Verdadeiro se o escopo está dentro desta concessão."""
        if self.role == "platform_admin":
            return scope is None
        if scope is None or scope.tenant_id != self.tenant_id:
            return False
        return not self.environments or scope.environment in self.environments


@dataclass
class Principal:
    """Sujeito autenticado: usuário, atribuições e atributos de sessão."""

    user: TenantUser
    assignments: tuple[RoleAssignment, ...] = ()
    mfa_verified: bool = False
    auth_method: str = "password"  # password | oidc | saml | api_key | mtls
    session_id: str = ""
    network: str = ""
    attributes: dict[str, Any] = field(default_factory=dict)

    @property
    def user_id(self) -> str:
        """Id do usuário autenticado."""
        return self.user.user_id


@dataclass(frozen=True)
class Decision:
    """Resultado explicável de autorização."""

    allowed: bool
    permission: str
    reasons: tuple[str, ...] = ()
    role: str = ""

    def require(self) -> None:
        """Levanta AuthorizationError se negado; retorna None se permitido."""
        if not self.allowed:
            raise AuthorizationError(
                f"acesso negado a {self.permission}: "
                + "; ".join(self.reasons or ("deny-by-default",)))


@dataclass(frozen=True)
class BreakGlassGrant:
    """Acesso emergencial temporário, justificado e aprovado por terceiro."""

    grant_id: str
    user_id: str
    tenant_id: str
    environments: tuple[str, ...]
    permissions: frozenset[str]
    reason: str
    approved_by: str
    expires_at: datetime
    created_at: datetime = field(default_factory=lambda: _now())

    def active_at(self, moment: datetime) -> bool:
        """Verdadeiro enquanto não expirou."""
        return _now(moment) < _now(self.expires_at)


class PolicyEngine:
    """Motor RBAC+ABAC deny-by-default com separação de funções."""

    def __init__(self, tenants: Mapping[str, Tenant] | None = None) -> None:
        """Recebe o cadastro de tenants para validar estado/política."""
        self.tenants: dict[str, Tenant] = dict(tenants or {})
        self.break_glass: dict[str, BreakGlassGrant] = {}

    def register_tenant(self, tenant: Tenant) -> Tenant:
        """Registra/atualiza tenant conhecido pelo motor."""
        self.tenants[tenant.tenant_id] = tenant
        return tenant

    def create_break_glass(
            self, *, user_id: str, tenant_id: str, permissions: Iterable[str],
            reason: str, approved_by: str, minutes: int = 30,
            environments: Iterable[str] = ("prod",),
            now: datetime | None = None) -> BreakGlassGrant:
        """Cria break-glass curto; autoaprovação e justificativa vazia negam."""
        user_id, approved_by = str(user_id).strip(), str(approved_by).strip()
        if not user_id:
            raise TenancyError("break-glass exige solicitante")
        if not reason.strip() or len(reason.strip()) < 12:
            raise TenancyError("break-glass exige justificativa detalhada")
        if not approved_by or approved_by == user_id:
            raise TenancyError("break-glass exige aprovador diferente do solicitante")
        if minutes < 1 or minutes > 240:
            raise TenancyError("break-glass deve durar entre 1 e 240 minutos")
        perms = frozenset(permissions)
        if not perms or not perms <= _DATA_PERMISSIONS:
            raise TenancyError("break-glass só concede permissões de dados conhecidas")
        tenant_id = normalize_tenant_id(tenant_id)
        envs = tuple(dict.fromkeys(
            normalize_tenant_id(e) for e in environments))
        if not envs:
            raise TenancyError("break-glass exige ao menos um ambiente")
        known = self.tenants.get(tenant_id)
        if self.tenants and known is None:
            raise TenancyError(f"break-glass p/ tenant desconhecido: {tenant_id}")
        if known is not None and not set(envs) <= set(known.environments):
            raise TenancyError("break-glass p/ ambiente inexistente no tenant")
        grant = BreakGlassGrant(
            grant_id="bg-" + uuid.uuid4().hex[:12], user_id=user_id,
            tenant_id=tenant_id, environments=envs,
            permissions=perms, reason=reason.strip(), approved_by=approved_by,
            expires_at=_now(now) + timedelta(minutes=minutes),
            created_at=_now(now))
        self.break_glass[grant.grant_id] = grant
        return grant

    def revoke_break_glass(self, grant_id: str) -> bool:
        """Revoga um grant de break-glass antes do TTL; True se existia."""
        return self.break_glass.pop(str(grant_id), None) is not None

    def revoke_break_glass_for_user(self, user_id: str,
                                    tenant_id: str | None = None) -> int:
        """Revoga grants de um usuário (offboarding), opcionalmente por tenant."""
        doomed = [gid for gid, g in self.break_glass.items()
                  if g.user_id == user_id
                  and (tenant_id is None or g.tenant_id == tenant_id)]
        for gid in doomed:
            del self.break_glass[gid]
        return len(doomed)

    def revoke_break_glass_for_tenant(self, tenant_id: str) -> int:
        """Revoga todos os grants de um tenant (suspensão/offboarding)."""
        doomed = [gid for gid, g in self.break_glass.items()
                  if g.tenant_id == tenant_id]
        for gid in doomed:
            del self.break_glass[gid]
        return len(doomed)

    def authorize(
            self, principal: Principal, permission: str,
            scope: TenantEnvironment | None = None, *,
            resource: Mapping[str, Any] | None = None,
            purpose: str = "", now: datetime | None = None) -> Decision:
        """Decide RBAC+ABAC; qualquer dúvida resulta em negação explicada."""
        moment = _now(now)
        reasons: list[str] = []
        if not isinstance(permission, str) or not permission.strip():
            return Decision(False, str(permission), ("permissão inválida",))
        if principal.user.status != "active":
            return Decision(False, permission, ("usuário desativado",))
        if permission in _DATA_PERMISSIONS and scope is None:
            return Decision(False, permission,
                            ("permissão de dados exige tenant/ambiente",))
        tenant = None
        if scope is not None:
            tenant = self.tenants.get(scope.tenant_id)
            if tenant is None:
                return Decision(False, permission, ("tenant desconhecido",))
            if scope.environment not in tenant.environments:
                return Decision(False, permission, ("ambiente inexistente no tenant",))
            if tenant.status != "active" and permission != "audit:read_tenant":
                return Decision(False, permission,
                                (f"tenant {tenant.status}",))
            if tenant.require_mfa and not principal.mfa_verified:
                return Decision(False, permission, ("MFA obrigatório do tenant",))
            # Rede ausente NÃO passa: allowlist exige rede conhecida e listada.
            if tenant.allowed_networks \
                    and principal.network not in tenant.allowed_networks:
                return Decision(False, permission, ("rede fora da allowlist",))

        # ABAC de recurso: TODOS os campos de escopo presentes precisam
        # concordar com o escopo (tenant_id conflitante com ori.tenant_id
        # é tentativa cross-tenant, não "primeiro campo vence").
        if resource is not None and scope is not None:
            for key in ("tenant_id", "ori.tenant_id"):
                value = resource.get(key)
                if value not in (None, "") and str(value) != scope.tenant_id:
                    return Decision(False, permission,
                                    ("recurso de outro tenant (cross-tenant)",))
            for key in ("environment", "ori.environment"):
                value = resource.get(key)
                if value not in (None, "") and str(value) != scope.environment:
                    return Decision(False, permission,
                                    ("recurso de outro ambiente",))
            sensitivity = str(resource.get("sensitivity", "")).strip().lower()
            if sensitivity in _RESTRICTED_SENSITIVITY \
                    and not principal.mfa_verified:
                return Decision(False, permission,
                                ("recurso restrito exige MFA",))

        # Break-glass válido concede só o que foi aprovado, no escopo exato.
        for grant in self.break_glass.values():
            if grant.user_id == principal.user_id and scope is not None \
                    and grant.tenant_id == scope.tenant_id \
                    and scope.environment in grant.environments \
                    and permission in grant.permissions \
                    and grant.active_at(moment):
                if not principal.mfa_verified:
                    return Decision(False, permission,
                                    ("break-glass exige MFA",),
                                    role="break_glass")
                if not purpose.strip():
                    return Decision(False, permission,
                                    ("break-glass exige finalidade declarada",))
                return Decision(True, permission,
                                (f"break-glass {grant.grant_id}",),
                                role="break_glass")

        for assignment in principal.assignments:
            if assignment.user_id != principal.user_id:
                continue
            if not assignment.active_at(moment):
                reasons.append(f"concessão {assignment.role} expirada")
                continue
            if assignment.role == "platform_admin" \
                    and permission in _DATA_PERMISSIONS:
                reasons.append("platform_admin não lê dados de cliente")
                continue
            if permission not in ROLE_PERMISSIONS[assignment.role]:
                continue
            if not assignment.covers(scope):
                reasons.append(f"{assignment.role} fora do escopo")
                continue
            # ABAC: ações destrutivas/aprovação exigem MFA sempre.
            if permission in {"soar:execute", "soar:approve", "keys:rotate",
                              "identity:manage", "identity:manage_tenant",
                              "tenant:manage", "tenant:suspend",
                              "policy:manage"} \
                    and not principal.mfa_verified:
                return Decision(False, permission,
                                ("ação sensível exige MFA",),
                                role=assignment.role)
            return Decision(True, permission,
                            (f"papel {assignment.role} no escopo",),
                            role=assignment.role)
        return Decision(False, permission,
                        tuple(reasons) or ("sem papel/permissão no escopo",))


# --------------------------------------------------------------------- sessões
@dataclass
class Session:
    """Sessão autenticada revogável, ligada a método e MFA."""

    session_id: str
    user_id: str
    auth_method: str
    mfa_verified: bool
    created_at: datetime
    expires_at: datetime
    revoked_at: datetime | None = None
    network: str = ""

    def active_at(self, moment: datetime) -> bool:
        """Verdadeiro se não revogada e não expirada."""
        return self.revoked_at is None and _now(moment) < _now(self.expires_at)


class SessionManager:
    """Emite/valida/revoga sessões opacas (token nunca é guardado em claro)."""

    def __init__(self, ttl_minutes: int = 480) -> None:
        """TTL padrão de 8h; sessões sensíveis devem usar TTL menor."""
        if not 1 <= ttl_minutes <= 24 * 60:
            raise TenancyError("TTL de sessão deve ficar entre 1min e 24h")
        self.ttl = timedelta(minutes=ttl_minutes)
        self._by_hash: dict[str, Session] = {}

    @staticmethod
    def _hash(token: str) -> str:
        """Hash do token para armazenamento."""
        return hashlib.sha256(token.encode()).hexdigest()

    def issue(self, user_id: str, *, auth_method: str = "oidc",
              mfa_verified: bool = False, network: str = "",
              now: datetime | None = None) -> tuple[str, Session]:
        """Emite token opaco e sessão; devolve o token uma única vez."""
        if not str(user_id).strip():
            raise TenancyError("sessão exige user_id")
        token = secrets.token_urlsafe(32)
        moment = _now(now)
        session = Session("ses-" + uuid.uuid4().hex[:12], user_id,
                          auth_method, mfa_verified, moment,
                          moment + self.ttl, network=network)
        self._by_hash[self._hash(token)] = session
        return token, session

    def validate(self, token: str, *, now: datetime | None = None,
                 expected_network: str | None = None) -> Session:
        """Valida token; expirado/revogado/desconhecido levanta erro.

        Com ``expected_network``, sessão usada de outra rede é negada
        (troca de rede no meio da sessão = possível roubo de token).
        """
        if not isinstance(token, str) or not token:
            raise AuthorizationError("sessão inválida, expirada ou revogada")
        session = self._by_hash.get(self._hash(token))
        if session is None or not session.active_at(_now(now)):
            raise AuthorizationError("sessão inválida, expirada ou revogada")
        if expected_network is not None and session.network \
                and expected_network != session.network:
            raise AuthorizationError("sessão usada de rede diferente")
        return session

    def active_session(self, session_id: str, user_id: str, *,
                       now: datetime | None = None) -> Session | None:
        """Sessão ativa por id+usuário (p/ validar principal de sessão)."""
        for session in self._by_hash.values():
            if session.session_id == session_id \
                    and session.user_id == user_id \
                    and session.active_at(_now(now)):
                return session
        return None

    def revoke(self, token: str, *, now: datetime | None = None) -> bool:
        """Revoga pelo token; verdadeiro se havia sessão ativa."""
        if not isinstance(token, str) or not token:
            return False
        session = self._by_hash.get(self._hash(token))
        if session is None or session.revoked_at is not None:
            return False
        session.revoked_at = _now(now)
        return True

    def revoke_user(self, user_id: str, *, now: datetime | None = None) -> int:
        """Revoga todas as sessões de um usuário (offboarding/incidente)."""
        count = 0
        for session in self._by_hash.values():
            if session.user_id == user_id and session.revoked_at is None:
                session.revoked_at = _now(now)
                count += 1
        return count


# ------------------------------------------------------------------ federação
@dataclass(frozen=True)
class FederatedClaims:
    """Claims já verificadas pelo protocolo OIDC/SAML."""

    subject: str
    email: str = ""
    display_name: str = ""
    groups: tuple[str, ...] = ()
    mfa_verified: bool = False
    issuer: str = ""
    audience: str = ""
    expires_at: datetime | None = None


def _str_tuple(value: Any, field_name: str) -> tuple[str, ...]:
    """Lista de strings de claims; string solta é UM item, nunca chars."""
    if value is None:
        return ()
    if isinstance(value, str):
        return (value,) if value.strip() else ()
    if isinstance(value, (list, tuple)):
        return tuple(str(v) for v in value if str(v).strip())
    raise AuthorizationError(f"claim {field_name} com tipo inválido")


class IdentityProvider(Protocol):
    """Interface de provedor: protocolo verifica assinatura; aqui mapeia."""

    def to_claims(self, raw: Mapping[str, Any]) -> FederatedClaims:
        """Converte claims brutas verificadas em FederatedClaims."""
        ...


class OidcClaimsAdapter:
    """Mapeia claims OIDC (iss/aud/exp/amr/acr/groups) já verificadas."""

    def __init__(self, *, issuer: str, audience: str) -> None:
        """Fixa emissor e audiência esperados (validação obrigatória)."""
        self.issuer, self.audience = issuer, audience

    def to_claims(self, raw: Mapping[str, Any], *,
                  now: datetime | None = None) -> FederatedClaims:
        """Valida iss/aud/exp e detecta MFA por amr/acr."""
        if raw.get("iss") != self.issuer:
            raise AuthorizationError("OIDC: emissor inesperado")
        aud = raw.get("aud")
        audiences = aud if isinstance(aud, (list, tuple)) else [aud]
        if self.audience not in audiences:
            raise AuthorizationError("OIDC: audiência inesperada")
        subject = str(raw.get("sub", "")).strip()
        if not subject:
            raise AuthorizationError("OIDC: sub ausente")
        exp = raw.get("exp")
        if isinstance(exp, bool):
            raise AuthorizationError("OIDC: exp inválido")
        try:
            expires = (datetime.fromtimestamp(float(exp), tz=timezone.utc)
                       if exp is not None else None)
        except (TypeError, ValueError, OverflowError) as exc:
            raise AuthorizationError("OIDC: exp inválido") from exc
        if expires is None or _now(now) >= expires:
            raise AuthorizationError("OIDC: token expirado ou sem exp")
        nbf = raw.get("nbf")
        if nbf is not None:
            try:
                not_before = datetime.fromtimestamp(float(nbf),
                                                    tz=timezone.utc)
            except (TypeError, ValueError, OverflowError) as exc:
                raise AuthorizationError("OIDC: nbf inválido") from exc
            if _now(now) < not_before:
                raise AuthorizationError("OIDC: token ainda não válido (nbf)")
        amr = {x.lower() for x in _str_tuple(raw.get("amr"), "amr")}
        mfa = bool(amr & {"mfa", "otp", "totp", "webauthn", "hwk"}) or \
            str(raw.get("acr", "")).strip().lower() in {"mfa", "aal2", "aal3"}
        return FederatedClaims(
            subject=subject, email=str(raw.get("email", "")),
            display_name=str(raw.get("name", "")),
            groups=_str_tuple(raw.get("groups"), "groups"),
            mfa_verified=mfa, issuer=self.issuer, audience=self.audience,
            expires_at=expires)


class SamlClaimsAdapter:
    """Mapeia atributos SAML de asserção já validada (XML-DSig fora daqui)."""

    def __init__(self, *, issuer: str, audience: str) -> None:
        """Fixa IdP e audiência (SP entityID) esperados."""
        self.issuer, self.audience = issuer, audience

    def to_claims(self, raw: Mapping[str, Any], *,
                  now: datetime | None = None) -> FederatedClaims:
        """Valida emissor/audiência/validade e AuthnContext com MFA."""
        if raw.get("issuer") != self.issuer:
            raise AuthorizationError("SAML: emissor inesperado")
        audience = raw.get("audience")
        audiences = audience if isinstance(audience, (list, tuple)) \
            else [audience]
        if self.audience not in audiences:
            raise AuthorizationError("SAML: audiência inesperada")
        subject = str(raw.get("name_id", "")).strip()
        if not subject:
            raise AuthorizationError("SAML: NameID ausente")
        expires = raw.get("not_on_or_after")
        try:
            if isinstance(expires, str):
                expires = datetime.fromisoformat(expires.replace("Z", "+00:00"))
        except ValueError as exc:  # fail-closed: nunca ValueError cru
            raise AuthorizationError("SAML: validade inválida") from exc
        if not isinstance(expires, datetime) or _now(now) >= _now(expires):
            raise AuthorizationError("SAML: asserção expirada ou sem validade")
        not_before = raw.get("not_before")
        try:
            if isinstance(not_before, str):
                not_before = datetime.fromisoformat(
                    not_before.replace("Z", "+00:00"))
        except ValueError as exc:
            raise AuthorizationError("SAML: not_before inválido") from exc
        if isinstance(not_before, datetime) and _now(now) < _now(not_before):
            raise AuthorizationError("SAML: asserção ainda não válida")
        context = str(raw.get("authn_context", "")).lower()
        mfa = any(x in context for x in ("mfa", "totp", "webauthn", "smartcard"))
        groups = raw.get("groups", raw.get("member_of"))
        return FederatedClaims(
            subject=subject,
            email=str(raw.get("email", "")),
            display_name=str(raw.get("display_name", "")),
            groups=_str_tuple(groups, "groups"), mfa_verified=mfa,
            issuer=self.issuer, audience=self.audience,
            expires_at=_now(expires))


def assignments_from_claims(
        claims: FederatedClaims, tenant_id: str,
        group_role_map: Mapping[str, str], *,
        environments: Iterable[str] = (),
        expires_at: datetime | None = None) -> tuple[RoleAssignment, ...]:
    """Grupos federados -> papéis, só via mapa explícito (allowlist).

    Grupo fora do mapa não concede nada; ``platform_admin`` nunca nasce
    de federação de cliente (administração da plataforma é separada).
    """
    if not claims.subject.strip():
        raise TenancyError("claims sem subject não geram atribuição")
    roles: list[str] = []
    for group in claims.groups:
        role = group_role_map.get(group)
        if role is None:
            continue
        if role == "platform_admin":
            raise TenancyError("federação não concede platform_admin")
        if role not in roles:
            roles.append(role)
    return tuple(RoleAssignment(claims.subject, role, tenant_id,
                                environments=tuple(environments),
                                expires_at=expires_at,
                                granted_by=f"federation:{claims.issuer}",
                                reason="grupo federado mapeado")
                 for role in roles)


# ---------------------------------------------------------------------- chaves
class TenantKeyring:
    """Chaves por tenant derivadas de chave-mestra (KMS/HSM em produção).

    ``seal``/``unseal`` usam fluxo HMAC-SHA256 + tag de autenticação como
    envelope do MVP local. Não substitui AEAD/KMS de produção; serve para
    provar isolamento criptográfico: selo de um tenant não abre em outro.
    """

    def __init__(self, master_key: bytes) -> None:
        """Exige chave-mestra forte; nunca embutir valor real no código."""
        if not isinstance(master_key, (bytes, bytearray)) \
                or len(master_key) < 32:
            raise TenancyError("chave-mestra deve ter ao menos 32 bytes")
        self._master = bytes(master_key)
        self._versions: dict[str, int] = {}
        # Salt aleatório por tenant: apagar o salt (offboarding) torna
        # selos/assinaturas antigos irrecuperáveis (crypto-shredding),
        # mesmo conhecendo a chave-mestra e o algoritmo de derivação.
        self._salts: dict[str, bytes] = {}

    def _salt(self, tenant_id: str, *, create: bool) -> bytes | None:
        """Salt do tenant; cria na primeira escrita, nunca ao verificar."""
        salt = self._salts.get(tenant_id)
        if salt is None and create:
            salt = secrets.token_bytes(16)
            self._salts[tenant_id] = salt
        return salt

    def _key(self, tenant_id: str, purpose: str,
              version: int | None = None, *, create: bool = True
              ) -> bytes | None:
        """Deriva chave isolada por tenant/finalidade/versão/salt."""
        salt = self._salt(tenant_id, create=create)
        if salt is None:
            return None
        version = version or self._versions.get(tenant_id, 1)
        msg = (f"ori-siem|{tenant_id}|{purpose}|v{version}|"
               f"{salt.hex()}").encode()
        return hmac.new(self._master, msg, hashlib.sha256).digest()

    def key_version(self, tenant_id: str) -> int:
        """Versão corrente da chave do tenant (novas escritas)."""
        return self._versions.get(normalize_tenant_id(tenant_id), 1)

    def rotate(self, tenant_id: str) -> int:
        """Rotaciona a versão e devolve a nova; selos antigos continuam
        abrindo (versões anteriores são tentadas na leitura), escritas
        novas usam a versão nova."""
        tenant_id = normalize_tenant_id(tenant_id)
        self._salt(tenant_id, create=True)
        self._versions[tenant_id] = self._versions.get(tenant_id, 1) + 1
        return self._versions[tenant_id]

    def forget_tenant(self, tenant_id: str) -> None:
        """Crypto-shredding: apaga salt/versão; material antigo não abre."""
        tenant_id = normalize_tenant_id(tenant_id)
        self._salts.pop(tenant_id, None)
        self._versions.pop(tenant_id, None)

    def sign(self, tenant_id: str, payload: bytes) -> str:
        """Assinatura HMAC hex do payload com a chave do tenant."""
        return hmac.new(self._key(normalize_tenant_id(tenant_id), "sign"),
                        payload, hashlib.sha256).hexdigest()

    def verify(self, tenant_id: str, payload: bytes, signature: str) -> bool:
        """Verifica assinatura (qualquer versão viva) em tempo constante."""
        if not isinstance(signature, str):
            return False
        tenant_id = normalize_tenant_id(tenant_id)
        for version in range(self.key_version(tenant_id), 0, -1):
            key = self._key(tenant_id, "sign", version, create=False)
            if key is None:
                return False
            expected = hmac.new(key, payload, hashlib.sha256).hexdigest()
            if hmac.compare_digest(expected, signature):
                return True
        return False

    def seal(self, tenant_id: str, plaintext: bytes) -> str:
        """Sela bytes para o tenant (nonce + fluxo HMAC + tag), base64."""
        tenant_id = normalize_tenant_id(tenant_id)
        key = self._key(tenant_id, "seal")
        nonce = secrets.token_bytes(16)
        stream = b""
        counter = 0
        while len(stream) < len(plaintext):
            stream += hmac.new(key, nonce + counter.to_bytes(4, "big"),
                               hashlib.sha256).digest()
            counter += 1
        cipher = bytes(a ^ b for a, b in zip(plaintext, stream))
        tag = hmac.new(key, b"tag|" + nonce + cipher, hashlib.sha256).digest()
        return base64.urlsafe_b64encode(nonce + tag + cipher).decode()

    def unseal(self, tenant_id: str, sealed: str) -> bytes:
        """Abre selo do mesmo tenant; outro tenant/adulteração levanta erro."""
        tenant_id = normalize_tenant_id(tenant_id)
        try:
            blob = base64.urlsafe_b64decode(sealed.encode())
        except Exception as exc:
            raise TenancyError("selo inválido") from exc
        if len(blob) < 48:
            raise TenancyError("selo inválido")
        nonce, tag, cipher = blob[:16], blob[16:48], blob[48:]
        # Tenta a versão corrente e as anteriores (rotação não órfã selo);
        # tenant esquecido (crypto-shredding) não tem chave: nega.
        key = None
        for version in range(self.key_version(tenant_id), 0, -1):
            candidate = self._key(tenant_id, "seal", version, create=False)
            if candidate is None:
                break
            expected = hmac.new(candidate, b"tag|" + nonce + cipher,
                                hashlib.sha256).digest()
            if hmac.compare_digest(tag, expected):
                key = candidate
                break
        if key is None:
            raise AuthorizationError("selo não pertence a este tenant ou foi adulterado")
        stream = b""
        counter = 0
        while len(stream) < len(cipher):
            stream += hmac.new(key, nonce + counter.to_bytes(4, "big"),
                               hashlib.sha256).digest()
            counter += 1
        return bytes(a ^ b for a, b in zip(cipher, stream))


# -------------------------------------------------------------------- auditoria
@dataclass
class AuditLog:
    """Auditoria append-only encadeada por hash (evidência verificável)."""

    entries: list[dict[str, Any]] = field(default_factory=list)

    def record(self, *, actor: str, action: str, tenant_id: str | None,
               environment: str | None = None, decision: str = "allow",
               detail: str = "", now: datetime | None = None) -> dict[str, Any]:
        """Acrescenta entrada com hash do conteúdo + hash anterior."""
        if not str(actor).strip() or not str(action).strip():
            raise TenancyError("auditoria exige ator e ação")
        # Normalizar o escopo: "Cliente-A" gravado cru sumiria da
        # consulta for_tenant("cliente-a") do auditor do cliente.
        tenant_id = normalize_tenant_id(tenant_id) if tenant_id else None
        environment = normalize_tenant_id(environment) if environment else None
        previous = self.entries[-1]["hash"] if self.entries else "genesis"
        entry = {
            "seq": len(self.entries) + 1, "at": _now(now).isoformat(),
            "actor": actor, "action": action, "tenant_id": tenant_id,
            "environment": environment, "decision": decision,
            "detail": detail, "previous_hash": previous,
        }
        blob = json.dumps(entry, sort_keys=True, ensure_ascii=False).encode()
        entry["hash"] = hashlib.sha256(blob).hexdigest()
        self.entries.append(entry)
        return copy.deepcopy(entry)

    def verify_chain(self) -> bool:
        """Recalcula a cadeia; falso se algo foi alterado/removido."""
        previous = "genesis"
        for index, entry in enumerate(self.entries, start=1):
            if entry.get("seq") != index or entry.get("previous_hash") != previous:
                return False
            payload = {k: v for k, v in entry.items() if k != "hash"}
            blob = json.dumps(payload, sort_keys=True,
                              ensure_ascii=False).encode()
            if hashlib.sha256(blob).hexdigest() != entry.get("hash"):
                return False
            previous = entry["hash"]
        return True

    def for_tenant(self, tenant_id: str) -> list[dict[str, Any]]:
        """Entradas de um tenant (auditor do cliente não vê outros)."""
        tenant_id = normalize_tenant_id(tenant_id)
        return copy.deepcopy(
            [e for e in self.entries if e.get("tenant_id") == tenant_id])


# ------------------------------------------------------------------------ store
_COLLECTIONS = ("events", "alerts", "cases", "cti", "vulns", "dashboards")
_COLLECTION_PERMISSION = {
    "events": "events:read", "alerts": "alerts:read",
    "cases": "cases:read", "cti": "cti:read", "vulns": "vulns:read",
    "dashboards": "dashboards:read",
}
_WRITE_PERMISSION = {
    "events": "events:ingest", "alerts": "alerts:write",
    "cases": "cases:write", "cti": "cti:write", "vulns": "vulns:write",
    "dashboards": "dashboards:write",
}


class TenantStore:
    """Store particionado por tenant/ambiente com autorização em toda operação.

    Administração centralizada: usuários e atribuições vivem aqui uma única
    vez; dados vivem em partições ``tenant/ambiente/coleção`` sem caminho
    de leitura global. IDs iguais em tenants diferentes não colidem.
    """

    def __init__(self, master_key: bytes | None = None) -> None:
        """Cria cadastro, política, sessões, chaves e auditoria."""
        self.tenants: dict[str, Tenant] = {}
        self.users: dict[str, TenantUser] = {}
        self.assignments: list[RoleAssignment] = []
        self.policy = PolicyEngine(self.tenants)
        self.sessions = SessionManager()
        self.keyring = TenantKeyring(master_key or secrets.token_bytes(32))
        self.audit = AuditLog()
        self._data: dict[str, dict[str, dict[str, dict[str, Any]]]] = {}

    def _effective(self, principal: Principal,
                   now: datetime | None = None) -> Principal:
        """Principal efetivo p/ operar no store.

        Sem ``session_id``: principal local confiável (bootstrap/testes
        em processo). Com ``session_id``: a sessão precisa existir,
        estar ativa e ser do usuário; MFA/rede/método vêm da sessão e
        as atribuições são relidas do cadastro — revogar sessão,
        desativar usuário ou retirar papel vale na operação seguinte,
        mesmo com um objeto Principal antigo em mãos.
        """
        if not principal.session_id:
            return principal
        session = self.sessions.active_session(
            principal.session_id, principal.user_id, now=now)
        if session is None:
            raise AuthorizationError("sessão inválida, expirada ou revogada")
        user = self.users.get(principal.user_id)
        if user is None:
            raise AuthorizationError("usuário da sessão desconhecido")
        return Principal(
            user=user,
            assignments=tuple(a for a in self.assignments
                              if a.user_id == principal.user_id),
            mfa_verified=session.mfa_verified,
            auth_method=session.auth_method,
            session_id=session.session_id, network=session.network)

    def principal_from_session(self, token: str, *,
                               now: datetime | None = None,
                               expected_network: str | None = None
                               ) -> Principal:
        """Principal a partir de token de sessão válido (login real)."""
        session = self.sessions.validate(
            token, now=now, expected_network=expected_network)
        user = self.users.get(session.user_id)
        if user is None or user.status != "active":
            raise AuthorizationError("usuário da sessão inativo/desconhecido")
        return self._effective(Principal(
            user=user, session_id=session.session_id), now=now)

    # ---- administração centralizada -------------------------------------
    def create_tenant(self, tenant: Tenant, *, actor: Principal | None = None,
                      now: datetime | None = None) -> Tenant:
        """Cria tenant e partições; com actor, exige platform_admin."""
        if actor is not None:
            actor = self._effective(actor, now)
            self.policy.authorize(actor, "tenant:create", now=now).require()
        if tenant.tenant_id in self.tenants:
            raise TenancyError(f"tenant já existe: {tenant.tenant_id}")
        self.tenants[tenant.tenant_id] = tenant
        self.policy.register_tenant(tenant)
        self._data[tenant.tenant_id] = {
            env: {name: {} for name in _COLLECTIONS}
            for env in tenant.environments}
        self.audit.record(actor=actor.user_id if actor else "system",
                          action="tenant:create", tenant_id=tenant.tenant_id,
                          detail=tenant.name, now=now)
        return tenant

    def add_user(self, user: TenantUser) -> TenantUser:
        """Cadastra especialista uma única vez na administração central."""
        if user.user_id in self.users:
            raise TenancyError(f"usuário já existe: {user.user_id}")
        self.users[user.user_id] = user
        return user

    def assign(self, assignment: RoleAssignment, *,
               actor: Principal | None = None,
               now: datetime | None = None) -> RoleAssignment:
        """Concede papel com escopo; tenant_admin só concede no seu tenant.

        Quem concede via ``identity:manage_tenant`` (tenant_admin) não
        escala: não concede ``tenant_admin``/``platform_admin``, não
        concede a si mesmo e só cobre ambientes que ele próprio cobre.
        """
        if assignment.user_id not in self.users:
            raise TenancyError(f"usuário desconhecido: {assignment.user_id}")
        if assignment.role != "platform_admin" \
                and assignment.tenant_id not in self.tenants:
            raise TenancyError(f"tenant desconhecido: {assignment.tenant_id}")
        if assignment.tenant_id is not None:
            tenant_envs = self.tenants[assignment.tenant_id].environments
            if not set(assignment.environments) <= set(tenant_envs):
                raise TenancyError(
                    "atribuição p/ ambiente inexistente no tenant")
        for existing in self.assignments:
            if (existing.user_id, existing.role, existing.tenant_id,
                    existing.environments) == (
                    assignment.user_id, assignment.role,
                    assignment.tenant_id, assignment.environments) \
                    and existing.active_at(_now(now)):
                raise TenancyError("atribuição idêntica já vigente")
        if actor is not None:
            actor = self._effective(actor, now)
            platform = self.policy.authorize(
                actor, "identity:manage", now=now).allowed
            if assignment.role == "platform_admin" \
                    or assignment.tenant_id is None:
                if not platform:
                    self.policy.authorize(actor, "identity:manage",
                                          now=now).require()
            elif not platform:
                if assignment.role == "tenant_admin":
                    raise AuthorizationError(
                        "tenant_admin não concede tenant_admin")
                if assignment.user_id == actor.user_id:
                    raise AuthorizationError(
                        "tenant_admin não concede papel a si mesmo")
                tenant_envs = self.tenants[assignment.tenant_id].environments
                granted_envs = assignment.environments or tenant_envs
                for env in granted_envs:
                    self.policy.authorize(
                        actor, "identity:manage_tenant",
                        TenantEnvironment(assignment.tenant_id, env),
                        now=now).require()
        self.assignments.append(assignment)
        self.audit.record(
            actor=actor.user_id if actor else "system",
            action="identity:assign", tenant_id=assignment.tenant_id,
            detail=f"{assignment.user_id} -> {assignment.role}", now=now)
        return assignment

    def principal(self, user_id: str, *, mfa_verified: bool = False,
                  auth_method: str = "oidc", session_id: str = "",
                  network: str = "") -> Principal:
        """Monta principal com as atribuições centrais vigentes do usuário."""
        user = self.users.get(user_id)
        if user is None:
            raise TenancyError(f"usuário desconhecido: {user_id}")
        return Principal(
            user=user,
            assignments=tuple(a for a in self.assignments
                              if a.user_id == user_id),
            mfa_verified=mfa_verified, auth_method=auth_method,
            session_id=session_id, network=network)

    def disable_user(self, user_id: str, *, actor: Principal | None = None,
                     now: datetime | None = None) -> int:
        """Desativa usuário, revoga sessões e break-glass (offboarding)."""
        if actor is not None:
            actor = self._effective(actor, now)
            self.policy.authorize(actor, "identity:manage", now=now).require()
        user = self.users.get(user_id)
        if user is None:
            raise TenancyError(f"usuário desconhecido: {user_id}")
        user.status = "disabled"
        revoked = self.sessions.revoke_user(user_id, now=now)
        grants = self.policy.revoke_break_glass_for_user(user_id)
        self.audit.record(actor=actor.user_id if actor else "system",
                          action="identity:disable", tenant_id=None,
                          detail=f"{user_id} sessoes={revoked} "
                                 f"break_glass={grants}", now=now)
        return revoked

    def enable_user(self, user_id: str, *, actor: Principal | None = None,
                    now: datetime | None = None) -> TenantUser:
        """Reativa usuário (sessões revogadas não voltam; login novo)."""
        if actor is not None:
            actor = self._effective(actor, now)
            self.policy.authorize(actor, "identity:manage", now=now).require()
        user = self.users.get(user_id)
        if user is None:
            raise TenancyError(f"usuário desconhecido: {user_id}")
        user.status = "active"
        self.audit.record(actor=actor.user_id if actor else "system",
                          action="identity:enable", tenant_id=None,
                          detail=user_id, now=now)
        return user

    def revoke_assignment(self, user_id: str, *,
                          tenant_id: str | None = None,
                          role: str | None = None,
                          actor: Principal | None = None,
                          now: datetime | None = None) -> int:
        """Retira atribuições (filtro tenant/papel); devolve quantas saíram.

        Actor de tenant só revoga no próprio tenant; platform revoga
        qualquer uma. Sem actor = operação interna de bootstrap.
        """
        if tenant_id is not None:
            tenant_id = normalize_tenant_id(tenant_id)
        if actor is not None:
            actor = self._effective(actor, now)
            if not self.policy.authorize(actor, "identity:manage",
                                         now=now).allowed:
                if tenant_id is None:
                    raise AuthorizationError(
                        "revogação global exige identity:manage")
                tenant = self.tenants.get(tenant_id)
                if tenant is None:
                    raise TenancyError(f"tenant desconhecido: {tenant_id}")
                for env in tenant.environments:
                    self.policy.authorize(
                        actor, "identity:manage_tenant",
                        TenantEnvironment(tenant_id, env), now=now).require()
        kept, removed = [], 0
        for assignment in self.assignments:
            if assignment.user_id == user_id \
                    and (tenant_id is None
                         or assignment.tenant_id == tenant_id) \
                    and (role is None or assignment.role == role):
                removed += 1
            else:
                kept.append(assignment)
        self.assignments = kept
        self.audit.record(actor=actor.user_id if actor else "system",
                          action="identity:revoke_assignment",
                          tenant_id=tenant_id,
                          detail=f"{user_id} role={role} removidas={removed}",
                          now=now)
        return removed

    def offboard_from_tenant(self, user_id: str, tenant_id: str, *,
                             actor: Principal | None = None,
                             now: datetime | None = None) -> dict[str, int]:
        """Tira o especialista de UM cliente sem afetar os demais."""
        tenant_id = normalize_tenant_id(tenant_id)
        removed = self.revoke_assignment(user_id, tenant_id=tenant_id,
                                         actor=actor, now=now)
        grants = self.policy.revoke_break_glass_for_user(user_id, tenant_id)
        self.audit.record(actor=actor.user_id if actor else "system",
                          action="identity:offboard_tenant",
                          tenant_id=tenant_id,
                          detail=f"{user_id} atribuicoes={removed} "
                                 f"break_glass={grants}", now=now)
        return {"assignments": removed, "break_glass": grants}

    # ---- ciclo de vida do tenant -----------------------------------------
    def set_tenant_status(self, tenant_id: str, status: str, *,
                          actor: Principal | None = None,
                          now: datetime | None = None) -> Tenant:
        """Suspende/reativa/offboarding; suspender revoga break-glass."""
        tenant_id = normalize_tenant_id(tenant_id)
        tenant = self.tenants.get(tenant_id)
        if tenant is None:
            raise TenancyError(f"tenant desconhecido: {tenant_id}")
        if actor is not None:
            actor = self._effective(actor, now)
            self.policy.authorize(actor, "tenant:suspend", now=now).require()
        updated = _dc_replace(tenant, status=status)
        self.tenants[tenant_id] = updated
        self.policy.register_tenant(updated)
        grants = 0
        if status != "active":
            grants = self.policy.revoke_break_glass_for_tenant(tenant_id)
        self.audit.record(actor=actor.user_id if actor else "system",
                          action="tenant:status", tenant_id=tenant_id,
                          detail=f"{tenant.status} -> {status} "
                                 f"break_glass={grants}", now=now)
        return updated

    def export_tenant_data(self, principal: Principal, tenant_id: str, *,
                           now: datetime | None = None) -> dict[str, Any]:
        """Exporta dados+auditoria do tenant (LGPD/offboarding).

        Exige ``audit:read_tenant`` em TODOS os ambientes (auditor ou
        tenant_admin do cliente); platform_admin não exporta dado de
        cliente — separação de funções também na saída.
        """
        tenant_id = normalize_tenant_id(tenant_id)
        tenant = self.tenants.get(tenant_id)
        if tenant is None:
            raise TenancyError(f"tenant desconhecido: {tenant_id}")
        principal = self._effective(principal, now)
        if not principal.mfa_verified:
            raise AuthorizationError("exportação do tenant exige MFA")
        for env in tenant.environments:
            self.policy.authorize(principal, "audit:read_tenant",
                                  TenantEnvironment(tenant_id, env),
                                  now=now).require()
        data = {env: {name: [copy.deepcopy(r) for r in
                             self._data[tenant_id][env][name].values()]
                      for name in _COLLECTIONS}
                for env in tenant.environments}
        self.audit.record(actor=principal.user_id, action="tenant:export",
                          tenant_id=tenant_id, detail="exportacao LGPD",
                          now=now)
        return {"tenant_id": tenant_id, "status": tenant.status,
                "data": data, "audit": self.audit.for_tenant(tenant_id)}

    def offboard_tenant(self, tenant_id: str, *,
                        actor: Principal | None = None, purge: bool = False,
                        now: datetime | None = None) -> dict[str, Any]:
        """Offboarding do cliente; ``purge`` apaga dados e a chave.

        Sem purge: status ``offboarding`` bloqueia dados (auditoria do
        cliente continua legível p/ exportação). Com purge: partições
        esvaziadas, atribuições retiradas e crypto-shredding da chave.
        """
        tenant_id = normalize_tenant_id(tenant_id)
        if tenant_id not in self.tenants:
            raise TenancyError(f"tenant desconhecido: {tenant_id}")
        counts = {env: {name: len(self._data[tenant_id][env][name])
                        for name in _COLLECTIONS}
                  for env in self.tenants[tenant_id].environments}
        self.set_tenant_status(tenant_id, "offboarding", actor=actor, now=now)
        removed = 0
        if purge:
            for env in self._data[tenant_id]:
                for name in _COLLECTIONS:
                    self._data[tenant_id][env][name].clear()
            before = len(self.assignments)
            self.assignments = [a for a in self.assignments
                                if a.tenant_id != tenant_id]
            removed = before - len(self.assignments)
            self.keyring.forget_tenant(tenant_id)
        self.audit.record(actor=actor.user_id if actor else "system",
                          action="tenant:offboard", tenant_id=tenant_id,
                          detail=f"purge={purge} atribuicoes={removed}",
                          now=now)
        return {"tenant_id": tenant_id, "purged": purge, "counts": counts,
                "assignments_removed": removed}

    def rotate_tenant_key(self, principal: Principal,
                          scope: TenantEnvironment, *,
                          now: datetime | None = None) -> int:
        """Rotaciona chave do tenant (``keys:rotate`` + MFA, auditado)."""
        principal = self._effective(principal, now)
        self.policy.authorize(principal, "keys:rotate", scope,
                              now=now).require()
        version = self.keyring.rotate(scope.tenant_id)
        self.audit.record(actor=principal.user_id, action="keys:rotate",
                          tenant_id=scope.tenant_id,
                          environment=scope.environment,
                          detail=f"versao={version}", now=now)
        return version

    # ---- dados particionados ---------------------------------------------
    def _partition(self, scope: TenantEnvironment,
                   collection: str) -> dict[str, dict[str, Any]]:
        """Partição exata; coleção/tenant/ambiente inválidos levantam erro."""
        if collection not in _COLLECTIONS:
            raise TenancyError(f"coleção desconhecida: {collection!r}")
        try:
            return self._data[scope.tenant_id][scope.environment][collection]
        except KeyError as exc:
            raise TenancyError(f"escopo desconhecido: {scope.key}") from exc

    @staticmethod
    def stamp(record: Mapping[str, Any],
              scope: TenantEnvironment) -> dict[str, Any]:
        """Carimba tenant/ambiente; registro de outro tenant é recusado."""
        data = copy.deepcopy(dict(record))
        for field_name, expected in (("tenant_id", scope.tenant_id),
                                     ("environment", scope.environment)):
            for key in (field_name, f"ori.{field_name}"):
                current = data.get(key)
                if current not in (None, "") and str(current) != expected:
                    raise AuthorizationError(
                        f"registro marcado {key}={current!r} não entra "
                        f"em {scope.key} (cross-tenant)")
            data[field_name] = expected
            data[f"ori.{field_name}"] = expected
        return data

    def put(self, principal: Principal, scope: TenantEnvironment,
            collection: str, record: Mapping[str, Any], *,
            record_id: str | None = None, purpose: str = "",
            overwrite: bool = False,
            now: datetime | None = None) -> dict[str, Any]:
        """Grava registro só na partição autorizada, carimbado e assinado.

        ID já existente NÃO é sobrescrito em silêncio: atualização
        exige ``overwrite=True`` explícito (integridade do registro).
        """
        principal = self._effective(principal, now)
        permission = _WRITE_PERMISSION.get(collection, "")
        # Ingestão de eventos também é permitida a quem opera o tenant.
        decision = self.policy.authorize(principal, permission, scope,
                                         resource=record, purpose=purpose,
                                         now=now)
        if not decision.allowed and collection == "events":
            decision = self.policy.authorize(principal, "alerts:write", scope,
                                             resource=record, purpose=purpose,
                                             now=now)
        self.audit.record(actor=principal.user_id, action=f"{collection}:put",
                          tenant_id=scope.tenant_id,
                          environment=scope.environment,
                          decision="allow" if decision.allowed else "deny",
                          detail="; ".join(decision.reasons), now=now)
        decision.require()
        data = self.stamp(record, scope)
        rid = str(record_id or data.get("id") or uuid.uuid4().hex[:16])
        if not overwrite and rid in self._partition(scope, collection):
            raise TenancyError(
                f"registro {rid} já existe em {scope.key}/{collection}; "
                "use overwrite=True p/ atualizar")
        data["id"] = rid
        payload = json.dumps(data, sort_keys=True, default=str).encode()
        data["ori.record_signature"] = self.keyring.sign(scope.tenant_id, payload)
        self._partition(scope, collection)[rid] = copy.deepcopy(data)
        return copy.deepcopy(data)

    def get(self, principal: Principal, scope: TenantEnvironment,
            collection: str, record_id: str, *, purpose: str = "",
            now: datetime | None = None) -> dict[str, Any] | None:
        """Lê por id apenas dentro do escopo; outro tenant enxerga nada.

        ABAC do recurso é reaplicado no registro encontrado: registro
        restrito sem MFA é negado mesmo com permissão de leitura.
        """
        principal = self._effective(principal, now)
        permission = _COLLECTION_PERMISSION.get(collection, "")
        decision = self.policy.authorize(principal, permission, scope,
                                         purpose=purpose, now=now)
        record = None
        if decision.allowed:
            record = self._partition(scope, collection).get(str(record_id))
            if record is not None:
                decision = self.policy.authorize(
                    principal, permission, scope, resource=record,
                    purpose=purpose, now=now)
        self.audit.record(actor=principal.user_id, action=f"{collection}:get",
                          tenant_id=scope.tenant_id,
                          environment=scope.environment,
                          decision="allow" if decision.allowed else "deny",
                          detail=str(record_id), now=now)
        decision.require()
        return copy.deepcopy(record) if record is not None else None

    def list(self, principal: Principal, scope: TenantEnvironment,
             collection: str, *, purpose: str = "",
             now: datetime | None = None) -> list[dict[str, Any]]:
        """Lista somente a partição do escopo autorizado (cópias profundas).

        Registros restritos somem da lista de quem não tem MFA (ABAC
        por registro, sem vazar nem a existência via listagem).
        """
        principal = self._effective(principal, now)
        permission = _COLLECTION_PERMISSION.get(collection, "")
        decision = self.policy.authorize(principal, permission, scope,
                                         purpose=purpose, now=now)
        self.audit.record(actor=principal.user_id, action=f"{collection}:list",
                          tenant_id=scope.tenant_id,
                          environment=scope.environment,
                          decision="allow" if decision.allowed else "deny",
                          detail="; ".join(decision.reasons), now=now)
        decision.require()
        return [copy.deepcopy(r)
                for r in self._partition(scope, collection).values()
                if principal.mfa_verified
                or str(r.get("sensitivity", "")).strip().lower()
                not in _RESTRICTED_SENSITIVITY]

    def dashboard_summary(self, principal: Principal,
                          scope: TenantEnvironment, *,
                          purpose: str = "",
                          now: datetime | None = None) -> dict[str, Any]:
        """Contagens do dashboard apenas do tenant/ambiente autorizado.

        Só coleções que o principal pode ler entram nas contagens
        (client_readonly não infere volume de eventos/CTI do tenant).
        """
        principal = self._effective(principal, now)
        decision = self.policy.authorize(principal, "dashboards:read", scope,
                                         purpose=purpose, now=now)
        self.audit.record(actor=principal.user_id, action="dashboards:summary",
                          tenant_id=scope.tenant_id,
                          environment=scope.environment,
                          decision="allow" if decision.allowed else "deny",
                          detail="; ".join(decision.reasons), now=now)
        decision.require()
        counts = {}
        for name in _COLLECTIONS:
            if self.policy.authorize(principal, _COLLECTION_PERMISSION[name],
                                     scope, purpose=purpose,
                                     now=now).allowed:
                counts[name] = len(self._partition(scope, name))
        return {"tenant_id": scope.tenant_id,
                "environment": scope.environment, "counts": counts}

    def tenants_visible_to(self, principal: Principal, *,
                           now: datetime | None = None) -> list[str]:
        """Tenants que o principal pode ver (platform_admin vê cadastro).

        Só atribuições do próprio usuário, vigentes e de tenants
        existentes; usuário desativado não vê nenhum.
        """
        principal = self._effective(principal, now)
        if principal.user.status != "active":
            return []
        own = [a for a in principal.assignments
               if a.user_id == principal.user_id and a.active_at(_now(now))]
        if any(a.role == "platform_admin" for a in own):
            return sorted(self.tenants)
        return sorted({a.tenant_id for a in own
                       if a.tenant_id in self.tenants})
