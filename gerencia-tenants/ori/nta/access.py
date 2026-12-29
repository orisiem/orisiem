"""Usuários, convites, grupos, concessões, políticas e sessões."""
from __future__ import annotations

import re
import secrets
from datetime import timedelta

from .abac import OPERADORES
from .catalog import MODULOS
from .errors import (
    ConflictError,
    DeniedError,
    MfaRequiredError,
    NotFoundError,
    TenantIsolationError,
    ValidationError,
)
from .models import (
    AMBIENTES_VALIDOS,
    Concessao,
    Contexto,
    Convite,
    Grupo,
    PoliticaAbac,
    Sessao,
    Usuario,
    hash_token,
    novo_id,
)
from .rbac import ACOES, PAPEIS_DE_TENANT, PERMISSOES_POR_PAPEL

EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


class AccessMixin:
    # ------------------------------------------------------------------ #
    # convites
    # ------------------------------------------------------------------ #
    def _criar_convite(
        self, tenant_id: str, email: str, papel: str, ambiente: str,
        criado_por: str, validade_dias: int = 7,
    ) -> tuple[Convite, str]:
        token = secrets.token_urlsafe(24)
        agora = self.relogio.agora()
        conv = Convite(
            id=novo_id("cv"), token_hash=hash_token(token), tenant_id=tenant_id,
            email=email.strip().lower(), papel=papel, ambiente=ambiente,
            criado_por=criado_por, criado_em=agora,
            expira_em=agora + timedelta(days=int(validade_dias)),
        )
        self.store.convites[conv.id] = conv
        self.trilha.registrar(
            ator=criado_por, acao="convite.criado", tenant_id=tenant_id, ambiente=ambiente,
            alvo=email.strip().lower(), motivo="convite de usuario", papel=papel,
        )
        return conv, token

    def convidar(
        self, ctx: Contexto, tenant_id: str, email: str, papel: str,
        ambiente: str | None = None, validade_dias: int = 7,
    ) -> tuple[Convite, str]:
        ambiente = ambiente or ctx.ambiente
        self.exigir(ctx, "PLT-NTA", "administrar", tenant_id=tenant_id, ambiente=ambiente)
        if not EMAIL_RE.match(email or ""):
            raise ValidationError("E-mail inválido.")
        if papel not in PAPEIS_DE_TENANT:
            raise ValidationError(f"Papel inválido para usuário de tenant: {papel}.")
        t = self._tenant(tenant_id)
        if ambiente not in AMBIENTES_VALIDOS or ambiente not in t.ambientes:
            raise ValidationError(f"Ambiente inválido: {ambiente}.")
        for u in self.store.usuarios_do_tenant(tenant_id):
            if u.email == email.strip().lower():
                raise ConflictError("Usuário já cadastrado neste tenant.")
        return self._criar_convite(tenant_id, email, papel, ambiente, ctx.ator, validade_dias)

    def aceitar_convite(self, token: str, *, mfa_ativado: bool = True, ip: str = "127.0.0.1") -> Usuario:
        h = hash_token(token)
        conv = next((c for c in self.store.convites.values() if c.token_hash == h), None)
        if conv is None:
            raise NotFoundError("Convite inválido.")
        if conv.estado != "pendente":
            raise ConflictError("Convite já utilizado ou encerrado.")
        if self.relogio.agora() >= conv.expira_em:
            conv.estado = "expirado"
            self.trilha.registrar(
                ator=conv.email, acao="convite.expirado", tenant_id=conv.tenant_id,
                alvo=conv.id, resultado="erro", motivo="validade_vencida",
            )
            raise ConflictError("Convite expirado.")
        if not mfa_ativado:
            self.trilha.registrar(
                ator=conv.email, acao="negado.convite.aceite", tenant_id=conv.tenant_id,
                alvo=conv.id, resultado="negado", motivo="mfa_nao_ativado",
            )
            raise MfaRequiredError("MFA é obrigatório no primeiro acesso.")

        u = Usuario(
            id=novo_id("us"), tenant_id=conv.tenant_id, email=conv.email, papel=conv.papel,
            estado="ativo", mfa_ativa=True, criado_em=self.relogio.agora(),
            is_owner=conv.email in self.donos,
            servico=(conv.papel == "ingestao"),
            ultimo_uso=self.relogio.agora(),
        )
        self.store.usuarios[u.id] = u
        conv.estado = "aceito"
        self.trilha.registrar(
            ator=u.email, acao="convite.aceito", tenant_id=u.tenant_id, ambiente=conv.ambiente,
            alvo=u.id, motivo="cadastro concluido", papel=u.papel, ip=ip,
        )
        return u

    # ------------------------------------------------------------------ #
    # usuários
    # ------------------------------------------------------------------ #
    def obter_usuario(self, ctx: Contexto, usuario_id: str) -> Usuario:
        u = self.store.usuarios.get(usuario_id)
        if u is None:
            raise NotFoundError("Usuário inexistente.")
        if ctx is None or ctx.tenant_id != u.tenant_id:
            self.trilha.registrar(
                ator=getattr(ctx, "ator", "anonimo"), acao="negado.isolamento.usuario",
                tenant_id=getattr(ctx, "tenant_id", None), alvo=usuario_id,
                resultado="negado", motivo="usuario_de_outro_tenant",
            )
            raise TenantIsolationError("Usuário pertence a outro tenant.")
        return u

    def definir_papel(self, ctx: Contexto, usuario_id: str, novo_papel: str) -> Usuario:
        if novo_papel not in PAPEIS_DE_TENANT:
            raise ValidationError(f"Papel inválido: {novo_papel}.")
        u = self.obter_usuario(ctx, usuario_id)
        self.exigir(ctx, "PLT-NTA", "administrar", tenant_id=u.tenant_id, ambiente=ctx.ambiente)
        if ctx.usuario_id == u.id:
            raise DeniedError("Um usuário não altera o próprio papel.")
        anterior = u.papel
        u.papel = novo_papel
        self._revogar_sessoes_do_usuario(u.id, "mudanca de papel")
        self.trilha.registrar(
            ator=ctx.ator, acao="usuario.papel_alterado", tenant_id=u.tenant_id,
            alvo=u.id, motivo="mudanca de papel", de=anterior, para=novo_papel,
        )
        return u

    def permissoes_efetivas(self, u: Usuario) -> set:
        perms = set(PERMISSOES_POR_PAPEL.get(u.papel, set()))
        agora = self.relogio.agora()
        for c in self.store.concessoes_do_tenant(u.tenant_id):
            if c.usuario_id != u.id or c.revogada_em is not None:
                continue
            if c.expira_em is not None and agora >= c.expira_em:
                continue
            perms.add((c.modulo, c.acao))
        for gid in u.grupos:
            g = self.store.grupos.get(gid)
            if g is not None and g.tenant_id == u.tenant_id:
                perms |= set(g.permissoes)
        return perms

    # ------------------------------------------------------------------ #
    # grupos e concessões
    # ------------------------------------------------------------------ #
    def criar_grupo(self, ctx: Contexto, tenant_id: str, nome: str, permissoes: list[tuple[str, str]]) -> Grupo:
        self.exigir(ctx, "PLT-NTA", "administrar", tenant_id=tenant_id, ambiente=ctx.ambiente)
        if not (nome or "").strip():
            raise ValidationError("Nome do grupo é obrigatório.")
        perms: set = set()
        for modulo, acao in permissoes:
            if modulo not in MODULOS:
                raise ValidationError(f"Módulo inexistente: {modulo}.")
            if acao not in ACOES:
                raise ValidationError(f"Ação inválida: {acao}.")
            perms.add((modulo, acao))
        g = Grupo(id=novo_id("gr"), tenant_id=tenant_id, nome=nome.strip(), permissoes=perms)
        self.store.grupos[g.id] = g
        self.trilha.registrar(
            ator=ctx.ator, acao="grupo.criado", tenant_id=tenant_id, alvo=g.id, motivo="criacao de grupo",
        )
        return g

    def adicionar_ao_grupo(self, ctx: Contexto, grupo_id: str, usuario_id: str) -> Grupo:
        g = self.store.grupos.get(grupo_id)
        if g is None:
            raise NotFoundError("Grupo inexistente.")
        if ctx.tenant_id != g.tenant_id:
            raise TenantIsolationError("Grupo pertence a outro tenant.")
        self.exigir(ctx, "PLT-NTA", "administrar", tenant_id=g.tenant_id, ambiente=ctx.ambiente)
        u = self.obter_usuario(ctx, usuario_id)
        if u.id not in g.permissoes and u.id not in u.grupos:
            if u.id not in u.grupos:
                u.grupos.append(g.id)
        self.trilha.registrar(
            ator=ctx.ator, acao="grupo.membro_adicionado", tenant_id=g.tenant_id,
            alvo=f"{g.id}:{u.id}", motivo="inclusao em grupo",
        )
        return g

    def conceder(
        self, ctx: Contexto, usuario_id: str, modulo: str, acao: str,
        justificativa: str, expira_em=None,
    ) -> Concessao:
        u = self.obter_usuario(ctx, usuario_id)
        self.exigir(ctx, "PLT-NTA", "administrar", tenant_id=u.tenant_id, ambiente=ctx.ambiente)
        if modulo not in MODULOS or acao not in ACOES:
            raise ValidationError("Permissão inválida.")
        if len((justificativa or "").strip()) < 10:
            raise ValidationError("Justificativa obrigatória para concessão direta.")
        c = Concessao(
            id=novo_id("co"), tenant_id=u.tenant_id, usuario_id=u.id, modulo=modulo, acao=acao,
            concedido_por=ctx.ator, concedido_em=self.relogio.agora(),
            justificativa=justificativa.strip(), expira_em=expira_em,
        )
        self.store.concessoes[c.id] = c
        self.trilha.registrar(
            ator=ctx.ator, acao="concessao.criada", tenant_id=u.tenant_id, alvo=c.id,
            motivo=c.justificativa, modulo=modulo, acao_=acao, usuario=u.id,
        )
        return c

    def revogar_concessao(self, ctx: Contexto, concessao_id: str, motivo: str) -> Concessao:
        c = self.store.concessoes.get(concessao_id)
        if c is None:
            raise NotFoundError("Concessão inexistente.")
        if ctx.tenant_id != c.tenant_id:
            raise TenantIsolationError("Concessão pertence a outro tenant.")
        self.exigir(ctx, "PLT-NTA", "administrar", tenant_id=c.tenant_id, ambiente=ctx.ambiente)
        c.revogada_em = self.relogio.agora()
        c.motivo_revogacao = motivo
        self.trilha.registrar(
            ator=ctx.ator, acao="concessao.revogada", tenant_id=c.tenant_id, alvo=c.id, motivo=motivo,
        )
        return c

    # ------------------------------------------------------------------ #
    # políticas ABAC
    # ------------------------------------------------------------------ #
    def criar_politica_abac(
        self, ctx: Contexto, tenant_id: str, nome: str, atributo: str,
        operador: str, valor, modulos: tuple = (),
    ) -> PoliticaAbac:
        self.exigir(ctx, "PLT-NTA", "administrar", tenant_id=tenant_id, ambiente=ctx.ambiente)
        if operador not in OPERADORES:
            raise ValidationError(f"Operador inválido: {operador}.")
        for m in modulos:
            if m not in MODULOS:
                raise ValidationError(f"Módulo inexistente: {m}.")
        p = PoliticaAbac(
            id=novo_id("po"), tenant_id=tenant_id, nome=nome.strip(), atributo=atributo,
            operador=operador, valor=valor, modulos=tuple(modulos),
        )
        self.store.politicas[p.id] = p
        self.trilha.registrar(
            ator=ctx.ator, acao="politica.criada", tenant_id=tenant_id, alvo=p.id,
            motivo="politica abac", atributo=atributo, operador=operador,
        )
        return p

    # ------------------------------------------------------------------ #
    # sessões
    # ------------------------------------------------------------------ #
    def criar_sessao(
        self, usuario_id: str, tenant_id: str, ambiente: str | None = None, *,
        mfa_level: str = "otp", ip: str = "127.0.0.1",
    ) -> str:
        u = self.store.usuarios.get(usuario_id)
        if u is None or u.tenant_id != tenant_id:
            raise TenantIsolationError("Usuário não pertence ao tenant informado.")
        if u.estado != "ativo":
            raise DeniedError("Usuário não está ativo.")
        if not u.mfa_ativa:
            raise MfaRequiredError("MFA obrigatório para abrir sessão.")
        t = self._tenant(tenant_id)
        ambiente = ambiente or t.ambientes[0]
        agora = self.relogio.agora()
        minutos = int(t.politica.get("sessao_minutos", 60))
        token = secrets.token_urlsafe(32)
        s = Sessao(
            id=novo_id("ss"), token_hash=hash_token(token), usuario_id=u.id,
            tenant_id=tenant_id, ambiente=ambiente, criada_em=agora,
            expira_em=agora + timedelta(minutes=minutos), mfa_level=mfa_level, ip=ip,
        )
        self.store.sessoes[s.token_hash] = s
        u.ultimo_uso = agora
        self.trilha.registrar(
            ator=u.email, acao="sessao.criada", tenant_id=tenant_id, ambiente=ambiente,
            alvo=s.id, motivo="login", ip=ip,
        )
        return token

    def resolver_token(self, token: str) -> Contexto:
        s = self.store.sessoes.get(hash_token(token or ""))
        if s is None:
            raise DeniedError("Sessão inválida.")
        if s.revogada_em is not None:
            raise DeniedError("Sessão revogada.")
        if self.relogio.agora() >= s.expira_em:
            raise DeniedError("Sessão expirada.")

        if s.breakglass_id:
            bg = self.store.breakglass.get(s.breakglass_id)
            if bg is None or bg.estado != "ativo" or self.relogio.agora() >= (bg.expira_em or s.expira_em):
                raise DeniedError("Break-glass inativo ou expirado.")
            return Contexto(
                ator=bg.solicitante, papel="breakglass", tenant_id=s.tenant_id,
                ambiente=s.ambiente, sessao_id=s.id, mfa_level="forte",
                breakglass_id=bg.id, is_owner=False,
            )

        u = self.store.usuarios.get(s.usuario_id)
        if u is None or u.estado != "ativo":
            raise DeniedError("Usuário inativo.")
        t = self.store.tenants.get(s.tenant_id)
        if t is not None and t.estado.value in ("suspenso", "encerrando", "retencao", "descartado"):
            raise DeniedError("Tenant bloqueado.")
        return Contexto(
            ator=u.email, papel=u.papel, tenant_id=s.tenant_id, ambiente=s.ambiente,
            usuario_id=u.id, sessao_id=s.id, is_owner=u.is_owner, mfa_level=s.mfa_level,
        )

    def revogar_sessao(self, ctx: Contexto, sessao_id: str, motivo: str) -> Sessao:
        alvo = next((s for s in self.store.sessoes.values() if s.id == sessao_id), None)
        if alvo is None:
            raise NotFoundError("Sessão inexistente.")
        if ctx.tenant_id != alvo.tenant_id:
            raise TenantIsolationError("Sessão pertence a outro tenant.")
        self.exigir(ctx, "PLT-NTA", "administrar", tenant_id=alvo.tenant_id, ambiente=alvo.ambiente)
        alvo.revogada_em = self.relogio.agora()
        self.trilha.registrar(
            ator=ctx.ator, acao="sessao.revogada", tenant_id=alvo.tenant_id, alvo=alvo.id, motivo=motivo,
        )
        return alvo

    def _revogar_sessoes_do_usuario(self, usuario_id: str, motivo: str) -> int:
        agora = self.relogio.agora()
        n = 0
        for s in self.store.sessoes.values():
            if s.usuario_id == usuario_id and s.revogada_em is None:
                s.revogada_em = agora
                n += 1
        self.trilha.registrar(
            ator="sistema", acao="sessoes.revogadas_usuario", alvo=usuario_id, motivo=motivo,
        )
        return n

    def _revogar_sessoes_do_tenant(self, tenant_id: str, motivo: str) -> int:
        agora = self.relogio.agora()
        n = 0
        for s in self.store.sessoes.values():
            if s.tenant_id == tenant_id and s.revogada_em is None:
                s.revogada_em = agora
                n += 1
        self.trilha.registrar(
            ator="sistema", acao="sessoes.revogadas_tenant", tenant_id=tenant_id,
            motivo=motivo, quantidade=n,
        )
        return n