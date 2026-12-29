"""NTAService: orquestra autorização, contexto e mixins do NTA."""
from __future__ import annotations

from .abac import MotorAbac
from .access import AccessMixin
from .audit import TrilhaAuditoria
from .catalog import MODULOS_BASE
from .errors import DeniedError, FrozenError, TenantIsolationError
from .governance import GovernanceMixin
from .models import (
    ESTADOS_BLOQUEADOS,
    EstadoTenant,
    Relogio,
    Contexto,
)
from .modules import ModulesMixin
from .rbac import ACOES_DESTRUTIVAS
from .store import Store
from .tenancy import TenancyMixin


class NTAService(TenancyMixin, ModulesMixin, AccessMixin, GovernanceMixin):
    """Serviço único do NTA. Toda decisão passa por `exigir`."""

    def __init__(self, store: Store | None = None, relogio: Relogio | None = None,
                 donos: set[str] | None = None) -> None:
        self.store = store or Store()
        self.relogio = relogio or Relogio()
        self.trilha = TrilhaAuditoria(self.store, self.relogio)
        self.donos = set(donos or {"dono@ori.security"})
        self.abac = MotorAbac(self)

    # ------------------------------------------------------------------ #
    # permissões do contexto
    # ------------------------------------------------------------------ #
    def permissoes_do_contexto(self, ctx: Contexto) -> set:
        if ctx is None:
            return set()
        if ctx.breakglass_id:
            bg = self.store.breakglass.get(ctx.breakglass_id)
            if bg is None or bg.estado != "ativo":
                return set()
            if bg.expira_em is not None and self.relogio.agora() >= bg.expira_em:
                return set()
            return {(bg.modulo, a) for a in bg.acoes}
        if not ctx.usuario_id:
            return set()
        u = self.store.usuarios.get(ctx.usuario_id)
        if u is None or u.tenant_id != ctx.tenant_id or u.estado != "ativo":
            return set()
        return self.permissoes_efetivas(u)

    # ------------------------------------------------------------------ #
    # decisão de autorização (deny-by-default, fail-closed)
    # ------------------------------------------------------------------ #
    def exigir(self, ctx: Contexto | None, modulo: str, acao: str, *,
               tenant_id: str | None = None, ambiente: str | None = None,
               recurso: dict | None = None) -> bool:
        if ctx is None:
            raise DeniedError("Contexto ausente.")

        # 0. platform_admin nunca acessa dado de cliente
        if ctx.papel == "platform_admin":
            self.trilha.registrar(
                ator=ctx.ator, acao="negado.platform_admin_dados_cliente",
                tenant_id=tenant_id, ambiente=ambiente, alvo=f"{modulo}:{acao}",
                resultado="negado", motivo="platform_admin_sem_leitura_de_dados_de_cliente",
            )
            raise DeniedError("platform_admin não acessa dados de cliente.")

        # 1. fronteira de tenant
        if tenant_id is not None and ctx.tenant_id != tenant_id:
            self.trilha.registrar(
                ator=ctx.ator, acao="negado.isolamento", tenant_id=tenant_id, ambiente=ambiente,
                alvo=f"{modulo}:{acao}", resultado="negado", motivo="tenant_divergente",
            )
            raise TenantIsolationError("Acesso negado: registro pertence a outro tenant.")

        # 2. RBAC (teto do papel + concessões/grupos)
        perms = self.permissoes_do_contexto(ctx)
        if (modulo, acao) not in perms:
            self.trilha.registrar(
                ator=ctx.ator, acao="negado.rbac", tenant_id=tenant_id, ambiente=ambiente,
                alvo=f"{modulo}:{acao}", resultado="negado", motivo="sem_permissao",
            )
            raise DeniedError(f"Permissão negada: {modulo}:{acao}.")

        # 3. estado do tenant
        if tenant_id is not None:
            t = self.store.tenants.get(tenant_id)
            if t is None:
                raise DeniedError("Tenant inexistente.")
            if t.estado in ESTADOS_BLOQUEADOS and acao != "ver":
                self.trilha.registrar(
                    ator=ctx.ator, acao="negado.tenant_bloqueado", tenant_id=tenant_id,
                    alvo=f"{modulo}:{acao}", resultado="negado", motivo=f"tenant_{t.estado.value}",
                )
                raise DeniedError("Operação bloqueada pelo estado do tenant.")

            # 4. módulo habilitado / congelado
            if modulo not in MODULOS_BASE:
                amb = ambiente or ctx.ambiente or t.ambientes[0]
                reg = t.modulos.get(f"{modulo}@{amb}")
                if not reg or not reg.get("habilitado"):
                    self.trilha.registrar(
                        ator=ctx.ator, acao="negado.modulo_desabilitado", tenant_id=tenant_id,
                        ambiente=amb, alvo=f"{modulo}:{acao}", resultado="negado",
                        motivo="modulo_congelado_ou_desabilitado",
                    )
                    raise FrozenError(f"Módulo indisponível: {modulo}.")

        # 5. ABAC (só restringe)
        if not self.abac.avaliar(ctx, modulo, acao, recurso):
            self.trilha.registrar(
                ator=ctx.ator, acao="negado.abac", tenant_id=tenant_id, ambiente=ambiente,
                alvo=f"{modulo}:{acao}", resultado="negado", motivo="politica_abac",
            )
            raise DeniedError("Negado por política de atributos.")

        # 6. blindagem do dono para ações destrutivas
        if acao in ACOES_DESTRUTIVAS and not ctx.is_owner:
            self.trilha.registrar(
                ator=ctx.ator, acao="negado.acao_destrutiva", tenant_id=tenant_id,
                alvo=f"{modulo}:{acao}", resultado="negado", motivo="acao_exige_dono",
            )
            raise DeniedError("Ação destrutiva restrita aos e-mails donos.")

        return True

    # ------------------------------------------------------------------ #
    # atalho de teste/observabilidade
    # ------------------------------------------------------------------ #
    def estado_do_tenant(self, tenant_id: str) -> EstadoTenant:
        return self._tenant(tenant_id).estado