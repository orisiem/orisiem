"""Governança: revisão de acessos, dormência, privilégio excessivo, break-glass."""
from __future__ import annotations

import secrets
from datetime import timedelta

from .catalog import MODULOS, MODULOS_SENSIVEIS
from .errors import (
    ApprovalRequiredError,
    ConflictError,
    DeniedError,
    MfaRequiredError,
    NotFoundError,
    TenantIsolationError,
    ValidationError,
)
from .models import (
    BreakGlass,
    Campanha,
    Contexto,
    ItemRevisao,
    Sessao,
    hash_token,
    novo_id,
)
from .rbac import ACOES, PAPEIS_REVISORES, permissoes_do_papel

#: Ações que o break-glass pode carregar. Ações destrutivas são SEMPRE removidas do escopo.
ACOES_BREAKGLASS = ("ver", "criar", "editar", "executar")
PRAZO_CAMPANHA_DIAS = {"privilegiado": 30, "sensivel": 90, "padrao": 180, "evento": 14}


class GovernanceMixin:
    # ------------------------------------------------------------------ #
    # Revisão de acessos
    # ------------------------------------------------------------------ #
    def abrir_campanha(
        self, ctx: Contexto, tenant_id: str, escopo: str,
        *, prazo_dias: int | None = None, usuario_ids: list[str] | None = None,
    ) -> Campanha:
        self.exigir(ctx, "PLT-NTA", "administrar", tenant_id=tenant_id, ambiente=ctx.ambiente)
        if escopo not in PRAZO_CAMPANHA_DIAS:
            raise ValidationError(f"Escopo de campanha inválido: {escopo}.")
        dias = prazo_dias or PRAZO_CAMPANHA_DIAS[escopo]
        agora = self.relogio.agora()
        camp = Campanha(
            id=novo_id("cp"), tenant_id=tenant_id, escopo=escopo,
            aberta_em=agora, prazo_em=agora + timedelta(days=int(dias)),
        )
        alvo_ids = set(usuario_ids or [])
        for u in self.store.usuarios_do_tenant(tenant_id):
            if u.estado != "ativo":
                continue
            perms = self.permissoes_efetivas(u)
            privilegiado = any(a in ("administrar", "exportar", "aprovar") for _, a in perms)
            sensivel = any(m in MODULOS_SENSIVEIS for (m, _a) in perms)
            if escopo == "privilegiado" and not privilegiado:
                continue
            if escopo == "sensivel" and not sensivel:
                continue
            if escopo == "evento" and u.id not in alvo_ids:
                continue
            item = ItemRevisao(
                id=novo_id("ir"), campanha_id=camp.id, tenant_id=tenant_id, usuario_id=u.id,
                papel=u.papel, privilegiado=privilegiado, escopo=escopo,
                origens=self._origens_de(u),
                ultimo_uso_dias=self._dias_sem_uso(u),
            )
            self.store.itens_revisao[item.id] = item
            camp.itens.append(item.id)

        self.store.campanhas[camp.id] = camp
        self.trilha.registrar(
            ator=ctx.ator, acao="revisao.campanha_aberta", tenant_id=tenant_id, alvo=camp.id,
            motivo="revisao de acessos", escopo=escopo, itens=len(camp.itens),
        )
        return camp

    def _origens_de(self, u) -> list[str]:
        origens = [f"papel:{u.papel}"]
        if u.grupos:
            origens.append(f"grupos:{len(u.grupos)}")
        diretas = [c for c in self.store.concessoes_do_tenant(u.tenant_id)
                   if c.usuario_id == u.id and c.revogada_em is None]
        if diretas:
            origens.append(f"concessoes_diretas:{len(diretas)}")
        return origens

    def _dias_sem_uso(self, u) -> int | None:
        if u.ultimo_uso is None:
            return None
        return (self.relogio.agora() - u.ultimo_uso).days

    def decidir(self, ctx: Contexto, item_id: str, decisao: str, justificativa: str = "") -> ItemRevisao:
        item = self.store.itens_revisao.get(item_id)
        if item is None:
            raise NotFoundError("Item de revisão inexistente.")
        if ctx.tenant_id != item.tenant_id:
            raise TenantIsolationError("Item pertence a outro tenant.")
        if ctx.papel not in PAPEIS_REVISORES:
            raise DeniedError("Papel sem permissão para revisar acessos.")
        self.exigir(ctx, "PLT-NTA", "aprovar", tenant_id=item.tenant_id, ambiente=ctx.ambiente)
        if ctx.usuario_id == item.usuario_id:
            self.trilha.registrar(
                ator=ctx.ator, acao="negado.revisao.auto_revisao", tenant_id=item.tenant_id,
                alvo=item.id, resultado="negado", motivo="ninguem_revisa_o_proprio_acesso",
            )
            raise DeniedError("Ninguém revisa o próprio acesso.")
        if decisao not in ("manter", "revogar"):
            raise ValidationError("Decisão inválida: use manter ou revogar.")
        if decisao == "manter" and item.privilegiado and len((justificativa or "").strip()) < 10:
            raise ValidationError("Manter privilégio exige justificativa.")
        item.decisao = decisao
        item.justificativa = (justificativa or "").strip()
        item.decidido_por = ctx.ator
        item.decidido_em = self.relogio.agora()
        self.trilha.registrar(
            ator=ctx.ator, acao="revisao.decisao", tenant_id=item.tenant_id, alvo=item.id,
            motivo=item.justificativa, decisao=decisao, usuario=item.usuario_id,
        )
        return item

    def fechar_campanha(self, ctx: Contexto, campanha_id: str) -> dict:
        camp = self.store.campanhas.get(campanha_id)
        if camp is None:
            raise NotFoundError("Campanha inexistente.")
        if ctx.tenant_id != camp.tenant_id:
            raise TenantIsolationError("Campanha pertence a outro tenant.")
        self.exigir(ctx, "PLT-NTA", "administrar", tenant_id=camp.tenant_id, ambiente=ctx.ambiente)

        removidos = 0
        confirmados = 0
        sem_uso = 0
        tempos: list[float] = []

        for item_id in camp.itens:
            item = self.store.itens_revisao[item_id]
            if item.decisao is None:
                # SILÊNCIO: revoga privilégio e sensível; mantém acesso padrão
                if item.privilegiado or camp.escopo in ("privilegiado", "sensivel"):
                    item.decisao = "revogar"
                    item.justificativa = "silencio_revoga"
                else:
                    item.decisao = "manter"
                    item.justificativa = "silencio_mantem_padrao"
                item.decidido_por = "sistema"
                item.decidido_em = self.relogio.agora()
            if item.decisao == "revogar" and item.removido_em is None:
                self._revogar_usuario(item.usuario_id, f"revisao {camp.id}", ctx)
                item.removido_em = self.relogio.agora()
                item.remocao_confirmada = self._confirmar_remocao(item.usuario_id)
                removidos += 1
                if item.remocao_confirmada:
                    confirmados += 1
                tempos.append((item.removido_em - camp.aberta_em).total_seconds() / 3600.0)
            if item.ultimo_uso_dias is not None and item.ultimo_uso_dias > 90:
                sem_uso += 1

        camp.estado = "fechada"
        camp.fechada_em = self.relogio.agora()
        camp.metricas = {
            "itens": len(camp.itens),
            "removidos": removidos,
            "remocoes_confirmadas": confirmados,
            "tempo_mediano_remocao_h": round(sorted(tempos)[len(tempos) // 2], 2) if tempos else 0,
            "alto_risco_sem_uso": sem_uso,
            "sem_dono": sum(
                1 for i in camp.itens
                if self.store.itens_revisao[i].usuario_id in {
                    u.id for u in self.store.usuarios_do_tenant(camp.tenant_id)
                    if u.servico and not u.patrocinador
                }
            ),
        }
        self.trilha.registrar(
            ator=ctx.ator, acao="revisao.campanha_fechada", tenant_id=camp.tenant_id,
            alvo=camp.id, motivo="fechamento de campanha", **camp.metricas,
        )
        return camp.metricas

    def _revogar_usuario(self, usuario_id: str, motivo: str, ctx: Contexto) -> None:
        u = self.store.usuarios.get(usuario_id)
        if u is None:
            return
        u.estado = "revogado"
        u.motivo_estado = motivo
        u.grupos = []
        agora = self.relogio.agora()
        for c in self.store.concessoes_do_tenant(u.tenant_id):
            if c.usuario_id == u.id and c.revogada_em is None:
                c.revogada_em = agora
                c.motivo_revogacao = motivo
        self._revogar_sessoes_do_usuario(u.id, motivo)
        self.trilha.registrar(
            ator=ctx.ator, acao="usuario.acesso_revogado", tenant_id=u.tenant_id,
            alvo=u.id, motivo=motivo,
        )

    def _confirmar_remocao(self, usuario_id: str) -> bool:
        """Relê o estado real: sessões revogadas e nenhuma permissão ativa."""
        u = self.store.usuarios.get(usuario_id)
        if u is None or u.estado != "revogado":
            return False
        ativas = [s for s in self.store.sessoes_do_tenant(u.tenant_id)
                  if s.usuario_id == u.id and s.revogada_em is None]
        return not ativas

    # ------------------------------------------------------------------ #
    # Contas dormentes
    # ------------------------------------------------------------------ #
    def varrer_dormentes(self, ctx: Contexto) -> list[dict]:
        self.exigir(ctx, "PLT-NTA", "ver", tenant_id=ctx.tenant_id, ambiente=ctx.ambiente)
        resultado: list[dict] = []
        for u in self.store.usuarios_do_tenant(ctx.tenant_id):
            if u.estado != "ativo" or u.emergencia or u.servico:
                continue
            dias = self._dias_sem_uso(u)
            if dias is None:
                continue
            if dias >= 60:
                nivel = "suspensao_60"
            elif dias >= 45:
                nivel = "restricao_45"
            elif dias >= 30:
                nivel = "alerta_30"
            else:
                continue
            resultado.append({"usuario_id": u.id, "email": u.email, "dias": dias, "nivel": nivel})
        self.trilha.registrar(
            ator=ctx.ator, acao="dormentes.varredura", tenant_id=ctx.tenant_id,
            motivo="varredura de contas dormentes", encontrados=len(resultado),
        )
        return resultado

    def aplicar_dormentes(self, ctx: Contexto) -> list[dict]:
        self.exigir(ctx, "PLT-NTA", "administrar", tenant_id=ctx.tenant_id, ambiente=ctx.ambiente)
        aplicados: list[dict] = []
        for d in self.varrer_dormentes(ctx):
            u = self.store.usuarios[d["usuario_id"]]
            if d["nivel"] == "suspensao_60":
                u.estado = "suspenso"
                u.motivo_estado = "conta dormente ha 60 dias"
                self._revogar_sessoes_do_usuario(u.id, "conta dormente suspendida")
                aplicados.append({"usuario_id": u.id, "acao": "suspenso"})
            elif d["nivel"] == "restricao_45":
                u.estado = "restrito"
                u.motivo_estado = "conta dormente ha 45 dias"
                aplicados.append({"usuario_id": u.id, "acao": "restrito"})
            else:
                aplicados.append({"usuario_id": u.id, "acao": "alerta"})
        if aplicados:
            self.trilha.registrar(
                ator=ctx.ator, acao="dormentes.aplicado", tenant_id=ctx.tenant_id,
                motivo="aplicacao de dormencia", total=len(aplicados),
            )
        return aplicados

    # ------------------------------------------------------------------ #
    # Raio-X de privilégios
    # ------------------------------------------------------------------ #
    def raio_x(self, ctx: Contexto, usuario_id: str) -> dict:
        u = self.obter_usuario(ctx, usuario_id)
        self.exigir(ctx, "PLT-NTA", "ver", tenant_id=u.tenant_id, ambiente=ctx.ambiente)

        base = permissoes_do_papel(u.papel)
        perms = self.permissoes_efetivas(u)
        linhas = []
        for modulo, acao in sorted(perms):
            origens = []
            if (modulo, acao) in base:
                origens.append(f"papel:{u.papel}")
            for gid in u.grupos:
                g = self.store.grupos.get(gid)
                if g is not None and (modulo, acao) in g.permissoes:
                    origens.append(f"grupo:{g.nome}")
            if (modulo, acao) not in base:
                origens.append("concessao_direta")
            linhas.append({"modulo": modulo, "acao": acao, "origens": origens})

        fora_do_papel = [(m, a) for (m, a) in perms if (m, a) not in base]
        privilegio_excessivo = any(a in ("administrar", "exportar") for _, a in perms)
        conflito = any(
            (m, "aprovar") in perms and (m, "executar") in perms for m in MODULOS
        )
        return {
            "usuario_id": u.id,
            "email": u.email,
            "papel": u.papel,
            "permissoes": linhas,
            "flags": {
                "fora_do_papel": len(fora_do_papel) > 0,
                "privilegio_excessivo": privilegio_excessivo,
                "conflito_de_funcoes": conflito,
                "sem_dono": bool(u.servico and not u.patrocinador),
                "sem_uso_90d": (self._dias_sem_uso(u) or 0) > 90,
            },
        }

    # ------------------------------------------------------------------ #
    # Break-glass
    # ------------------------------------------------------------------ #
    def solicitar_breakglass(
        self, ctx: Contexto, *, tenant_id: str, ambiente: str, modulo: str,
        acoes: tuple = ("ver",), justificativa: str, ttl_minutos: int = 30,
    ) -> BreakGlass:
        if ctx is None:
            raise DeniedError("Contexto ausente.")
        if len((justificativa or "").strip()) < 20:
            raise ValidationError("Justificativa detalhada é obrigatória (mínimo 20 caracteres).")
        if modulo not in MODULOS:
            raise ValidationError(f"Módulo inexistente: {modulo}.")
        ttl = int(ttl_minutos)
        if ttl <= 0 or ttl > 120:
            raise ValidationError("TTL do break-glass deve ficar entre 1 e 120 minutos.")

        acoes = tuple(acoes or ("ver",))
        desconhecidas = [a for a in acoes if a not in ACOES]
        if desconhecidas:
            raise ValidationError("Ação desconhecida para break-glass.", acoes=desconhecidas)

        # Ações destrutivas nunca entram no escopo: são removidas, não recusam o pedido.
        permitidas = tuple(dict.fromkeys(a for a in acoes if a in ACOES_BREAKGLASS))
        removidas = tuple(dict.fromkeys(a for a in acoes if a not in ACOES_BREAKGLASS))
        if not permitidas:
            raise ValidationError(
                "Break-glass exige ao menos uma ação permitida (ver, criar, editar ou executar)."
            )

        t = self._tenant(tenant_id)
        if ambiente not in t.ambientes:
            raise ValidationError(f"Ambiente inválido: {ambiente}.")
        if t.estado.value in ("suspenso", "encerrando", "retencao", "descartado"):
            raise ConflictError("Tenant bloqueado não admite break-glass.")

        bg = BreakGlass(
            id=novo_id("bg"), tenant_id=tenant_id, ambiente=ambiente, modulo=modulo,
            acoes=permitidas, solicitante=ctx.ator, justificativa=justificativa.strip(),
            ttl_minutos=ttl, criado_em=self.relogio.agora(),
        )
        self.store.breakglass[bg.id] = bg
        self.trilha.registrar(
            ator=ctx.ator, acao="breakglass.solicitado", tenant_id=tenant_id, ambiente=ambiente,
            alvo=bg.id, motivo=bg.justificativa, modulo=modulo, ttl_minutos=ttl,
            acoes=list(permitidas), acoes_destrutivas_removidas=list(removidas),
        )
        if removidas:
            self.trilha.registrar(
                ator=ctx.ator, acao="breakglass.acoes_proibidas_removidas", tenant_id=tenant_id,
                ambiente=ambiente, alvo=bg.id, resultado="ajustado",
                motivo="acoes destrutivas removidas do escopo do break-glass",
                removidas=list(removidas),
            )
        return bg

    def aprovar_breakglass(self, ctx: Contexto, bg_id: str) -> BreakGlass:
        bg = self.store.breakglass.get(bg_id)
        if bg is None:
            raise NotFoundError("Break-glass inexistente.")
        if ctx.ator == bg.solicitante:
            self.trilha.registrar(
                ator=ctx.ator, acao="negado.breakglass.aprovacao", tenant_id=bg.tenant_id,
                alvo=bg_id, resultado="negado", motivo="autoaprovacao_proibida",
            )
            raise DeniedError("Aprovação de terceiro obrigatória.")
        if ctx.papel not in ("tenant_admin", "soc_manager", "platform_admin"):
            raise DeniedError("Papel sem permissão para aprovar break-glass.")
        if bg.estado != "pendente":
            raise ConflictError("Break-glass não está pendente.")
        bg.estado = "aprovado"
        bg.aprovado_por = ctx.ator
        bg.aprovado_em = self.relogio.agora()
        self.trilha.registrar(
            ator=ctx.ator, acao="breakglass.aprovado", tenant_id=bg.tenant_id, alvo=bg_id,
            motivo="aprovacao de terceiro",
        )
        return bg

    def ativar_breakglass(self, bg_id: str, *, mfa_confirmado: bool = False) -> Contexto:
        bg = self.store.breakglass.get(bg_id)
        if bg is None:
            raise NotFoundError("Break-glass inexistente.")
        if bg.estado != "aprovado":
            raise ApprovalRequiredError("Break-glass precisa de aprovação de terceiro.")
        if not mfa_confirmado:
            self.trilha.registrar(
                ator=bg.solicitante, acao="negado.breakglass.ativacao", tenant_id=bg.tenant_id,
                alvo=bg_id, resultado="negado", motivo="mfa_nao_confirmado",
            )
            raise MfaRequiredError("Ativação de break-glass exige MFA.")
        agora = self.relogio.agora()
        bg.estado = "ativo"
        bg.expira_em = agora + timedelta(minutes=bg.ttl_minutos)

        token = secrets.token_urlsafe(32)
        s = Sessao(
            id=novo_id("ss"), token_hash=hash_token(token), usuario_id=None,
            tenant_id=bg.tenant_id, ambiente=bg.ambiente, criada_em=agora,
            expira_em=bg.expira_em, mfa_level="forte", breakglass_id=bg.id,
        )
        self.store.sessoes[s.token_hash] = s
        bg.sessao_token_hash = s.token_hash
        self.trilha.registrar(
            ator=bg.solicitante, acao="breakglass.ativado", tenant_id=bg.tenant_id,
            ambiente=bg.ambiente, alvo=bg.id, motivo="acesso temporario",
            expira_em=bg.expira_em.isoformat(),
        )
        return Contexto(
            ator=bg.solicitante, papel="breakglass", tenant_id=bg.tenant_id,
            ambiente=bg.ambiente, sessao_id=s.id, mfa_level="forte", breakglass_id=bg.id,
        )

    def encerrar_breakglass(self, ctx: Contexto, bg_id: str, motivo: str) -> BreakGlass:
        bg = self.store.breakglass.get(bg_id)
        if bg is None:
            raise NotFoundError("Break-glass inexistente.")
        bg.estado = "encerrado"
        bg.encerrado_em = self.relogio.agora()
        bg.motivo_encerramento = motivo
        if bg.sessao_token_hash:
            s = self.store.sessoes.get(bg.sessao_token_hash)
            if s is not None:
                s.revogada_em = self.relogio.agora()
        self.trilha.registrar(
            ator=ctx.ator, acao="breakglass.encerrado", tenant_id=bg.tenant_id,
            alvo=bg.id, motivo=motivo,
        )
        return bg

    def expirar_breakglass(self) -> list[str]:
        agora = self.relogio.agora()
        expirados: list[str] = []
        for bg in self.store.breakglass.values():
            if bg.estado == "ativo" and bg.expira_em and agora >= bg.expira_em:
                bg.estado = "expirado"
                if bg.sessao_token_hash:
                    s = self.store.sessoes.get(bg.sessao_token_hash)
                    if s is not None:
                        s.revogada_em = agora
                self.trilha.registrar(
                    ator="sistema", acao="breakglass.expirado", tenant_id=bg.tenant_id,
                    alvo=bg.id, motivo="ttl vencido",
                )
                expirados.append(bg.id)
        return expirados

    def revisar_pos_uso(self, ctx: Contexto, bg_id: str, decisao: str, observacao: str = "") -> BreakGlass:
        bg = self.store.breakglass.get(bg_id)
        if bg is None:
            raise NotFoundError("Break-glass inexistente.")
        if decisao not in ("justificado", "encaminhado_incidente"):
            raise ValidationError("Decisão inválida para revisão pós-uso.")
        if ctx.ator == bg.solicitante:
            raise DeniedError("Revisão pós-uso exige revisor distinto.")
        bg.revisao_estado = decisao
        bg.revisado_por = ctx.ator
        bg.revisado_em = self.relogio.agora()
        self.trilha.registrar(
            ator=ctx.ator, acao="breakglass.revisao_pos_uso", tenant_id=bg.tenant_id,
            alvo=bg.id, motivo=observacao or decisao, decisao=decisao,
        )
        return bg