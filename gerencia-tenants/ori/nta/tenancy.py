"""Ciclo de vida do tenant: rascunho, provisionamento, ambientes, suspensão,
reativação, encerramento, retenção, descarte e canário de isolamento."""
from __future__ import annotations

import hashlib
import json
import secrets

from .catalog import COTAS_PADRAO, METRICAS_COTA, PACOTE_INICIAL, fechar_dependencias
from .errors import (
    ApprovalRequiredError,
    ConflictError,
    DeniedError,
    InvalidTransitionError,
    MfaRequiredError,
    NotFoundError,
    ProvisioningError,
    TenantIsolationError,
    ValidationError,
)
from .models import (
    AMBIENTES_VALIDOS,
    TRANSICOES,
    CertificadoDescarte,
    ChaveTenant,
    Contexto,
    EstadoTenant,
    Tenant,
    novo_id,
)

POLITICA_PADRAO = {
    "mfa_obrigatorio": True,
    "sessao_minutos": 60,
    "revisao_privilegiado_dias": 30,
    "revisao_sensivel_dias": 90,
    "revisao_padrao_dias": 180,
    "silencio_revoga": True,
}

RETENCAO_PADRAO = {
    "operacional_dias": 180,
    "sensivel_dias": 365,
    "auditoria_dias": 730,
    "carencia_pos_encerramento_dias": 30,
}


class TenancyMixin:
    # ------------------------------------------------------------------ #
    # utilidades
    # ------------------------------------------------------------------ #
    def _exigir_plataforma(self, ctx: Contexto, acao: str) -> None:
        if ctx is None:
            raise DeniedError("Contexto ausente.")
        if ctx.papel != "platform_admin":
            self.trilha.registrar(
                ator=ctx.ator, acao=f"negado.{acao}", resultado="negado",
                motivo="papel_sem_permissao_plataforma",
            )
            raise DeniedError("Ação restrita à operação da plataforma.")

    def _exigir_dono(self, ctx: Contexto, acao: str) -> None:
        if not ctx.is_owner:
            self.trilha.registrar(
                ator=ctx.ator, acao=f"negado.{acao}", tenant_id=ctx.tenant_id,
                resultado="negado", motivo="acao_restrita_ao_dono",
            )
            raise DeniedError("Ação restrita aos e-mails donos da plataforma.")

    def _tenant(self, tenant_id: str) -> Tenant:
        t = self.store.tenants.get(tenant_id)
        if not t:
            raise NotFoundError("Tenant inexistente.", tenant_id=tenant_id)
        return t

    def _transitar(self, t: Tenant, novo: EstadoTenant, ctx: Contexto, motivo: str) -> Tenant:
        if novo not in TRANSICOES.get(t.estado, set()):
            self.trilha.registrar(
                ator=ctx.ator, acao="tenant.transicao_invalida", tenant_id=t.id,
                alvo=f"{t.estado.value}->{novo.value}", resultado="negado", motivo=motivo,
            )
            raise InvalidTransitionError(
                f"Transição inválida: {t.estado.value} -> {novo.value}.",
                de=t.estado.value, para=novo.value,
            )
        anterior = t.estado
        t.estado = novo
        t.estado_desde = self.relogio.agora()
        t.historico.append({
            "de": anterior.value, "para": novo.value,
            "em": self.relogio.agora().isoformat(), "ator": ctx.ator, "motivo": motivo,
        })
        self.trilha.registrar(
            ator=ctx.ator, acao="tenant.transicao", tenant_id=t.id, alvo=t.id,
            motivo=motivo, de=anterior.value, para=novo.value,
        )
        return t

    # ------------------------------------------------------------------ #
    # 1. Criação (assistente -> rascunho)
    # ------------------------------------------------------------------ #
    def iniciar_rascunho(
        self,
        ctx: Contexto,
        *,
        nome: str,
        documento: str,
        segmento: str = "",
        pais: str = "BR",
        sensivel: bool = False,
        responsaveis: dict | None = None,
        ambientes: list[str] | None = None,
        modulos: list[str] | None = None,
        cotas: dict | None = None,
        politica: dict | None = None,
        retencao: dict | None = None,
    ) -> Tenant:
        self._exigir_plataforma(ctx, "tenant.criar")
        nome = (nome or "").strip()
        if not nome:
            raise ValidationError("Nome do tenant é obrigatório.")
        if not (documento or "").strip():
            raise ValidationError("Documento do tenant é obrigatório.")

        ambientes = list(ambientes or ["producao"])
        for amb in ambientes:
            if amb not in AMBIENTES_VALIDOS:
                raise ValidationError(f"Ambiente inválido: {amb}.")

        pacote = fechar_dependencias(list(modulos) if modulos is not None else list(PACOTE_INICIAL))

        modulos_reg: dict[str, dict] = {}
        for amb in ambientes:
            for mod in pacote:
                modulos_reg[f"{mod}@{amb}"] = {
                    "habilitado": True, "congelado": False, "congelado_em": None,
                    "descarte_previsto_em": None, "dados_descartados": False,
                    "motivo": "pacote inicial",
                }

        base_cotas = dict(COTAS_PADRAO)
        if cotas:
            for k, v in cotas.items():
                if k in METRICAS_COTA:
                    base_cotas[k] = int(v)
        cotas_reg = {
            amb: {m: {"limite": int(base_cotas[m]), "consumo": 0, "excedido": 0} for m in METRICAS_COTA}
            for amb in ambientes
        }

        polit = dict(POLITICA_PADRAO)
        if politica:
            polit.update(politica)
        ret = dict(RETENCAO_PADRAO)
        if retencao:
            ret.update({k: int(v) for k, v in retencao.items()})

        agora = self.relogio.agora()
        t = Tenant(
            id=novo_id("tn"), nome=nome, documento=documento.strip(), segmento=segmento,
            pais=pais, estado=EstadoTenant.RASCUNHO, sensivel=bool(sensivel),
            ambientes=ambientes, modulos=modulos_reg, cotas=cotas_reg, retencao=ret,
            legal_hold=False, politica=polit, responsaveis=dict(responsaveis or {}),
            criado_em=agora, estado_desde=agora,
        )
        self.store.tenants[t.id] = t
        self.trilha.registrar(
            ator=ctx.ator, acao="tenant.rascunho_criado", tenant_id=t.id, alvo=t.id,
            motivo="assistente de criacao", nome=nome, ambientes=ambientes,
        )
        return t

    # ------------------------------------------------------------------ #
    # 2. Provisionamento (tudo ou nada)
    # ------------------------------------------------------------------ #
    def confirmar_provisionamento(
        self,
        ctx: Contexto,
        tenant_id: str,
        *,
        aprovacoes: list[str] | None = None,
        admin_email: str | None = None,
        falhar_em: str | None = None,
    ) -> dict:
        self._exigir_plataforma(ctx, "tenant.provisionar")
        t = self._tenant(tenant_id)
        if t.estado != EstadoTenant.RASCUNHO:
            raise InvalidTransitionError("Somente tenants em rascunho podem ser provisionados.")

        aprovs = {a.strip().lower() for a in (aprovacoes or []) if a and a.strip()}
        aprovs.discard(ctx.ator.lower())
        minimo = 2 if t.sensivel else 1
        if len(aprovs) < minimo:
            self.trilha.registrar(
                ator=ctx.ator, acao="tenant.provisionamento_negado", tenant_id=t.id,
                resultado="negado", motivo="aprovacao_insuficiente",
            )
            raise ApprovalRequiredError("Aprovação insuficiente para provisionar o tenant.")

        self._transitar(t, EstadoTenant.PROVISIONANDO, ctx, "provisionamento aprovado")

        desfazer: list = []
        try:
            # fase 1 — chaves
            if falhar_em == "chaves":
                raise RuntimeError("falha simulada na fase de chaves")
            chave = ChaveTenant(id=novo_id("ch"), tenant_id=t.id, finalidade="dados_tenant",
                                criada_em=self.relogio.agora())
            self.store.chaves[chave.id] = chave
            t.chave_id = chave.id
            desfazer.append(lambda cid=chave.id: self._remover_chave(cid))

            # fase 2 — canário de isolamento
            if falhar_em == "canario":
                raise RuntimeError("falha simulada na fase do canario")
            t.canario_marcador = secrets.token_hex(16)
            self.store.eventos_sinteticos[t.id] = {
                "tenant_id": t.id, "marcador": t.canario_marcador, "tipo": "canario",
            }
            desfazer.append(lambda tid=t.id: self.store.eventos_sinteticos.pop(tid, None))

            # fase 3 — verificação de saúde
            if falhar_em == "saude":
                raise RuntimeError("falha simulada na verificacao de saude")
            if not t.chave_id or t.id not in self.store.eventos_sinteticos:
                raise RuntimeError("verificacao de saude falhou")
        except Exception as exc:  # compensação integral (tudo ou nada)
            for fn in reversed(desfazer):
                try:
                    fn()
                except Exception:  # pragma: no cover - compensação best effort
                    pass
            # nenhuma referência pendurada no tenant após o rollback
            self._remover_chaves_do_tenant(t.id)
            self.store.eventos_sinteticos.pop(t.id, None)
            t.chave_id = None
            t.canario_marcador = None
            t.estado = EstadoTenant.RASCUNHO
            t.estado_desde = self.relogio.agora()
            t.historico.append({
                "de": "provisionando", "para": "rascunho",
                "em": self.relogio.agora().isoformat(), "ator": ctx.ator,
                "motivo": "falha no provisionamento com rollback",
            })
            self.trilha.registrar(
                ator=ctx.ator, acao="tenant.provisionamento_falhou", tenant_id=t.id,
                resultado="erro", motivo=str(exc),
            )
            raise ProvisioningError("Provisionamento falhou e foi revertido.", causa=str(exc))

        self._transitar(t, EstadoTenant.ATIVO, ctx, "provisionamento concluido")

        token_admin = None
        if admin_email:
            _convite, token_admin = self._criar_convite(
                t.id, admin_email, "tenant_admin", t.ambientes[0], ctx.ator, 7,
            )
        return {"tenant": t, "convite_token": token_admin}

    def _remover_chave(self, chave_id: str) -> None:
        self.store.chaves.pop(chave_id, None)

    def _remover_chaves_do_tenant(self, tenant_id: str) -> None:
        alvos = [k for k, v in self.store.chaves.items()
                 if getattr(v, "tenant_id", None) == tenant_id and getattr(v, "destruida_em", None) is None]
        for k in alvos:
            self.store.chaves.pop(k, None)

    # ------------------------------------------------------------------ #
    # 3. Suspensão, restrição e reativação
    # ------------------------------------------------------------------ #
    def suspender(self, ctx: Contexto, tenant_id: str, motivo: str) -> Tenant:
        self._exigir_plataforma(ctx, "tenant.suspender")
        t = self._tenant(tenant_id)
        self._transitar(t, EstadoTenant.SUSPENSO, ctx, motivo)
        self._revogar_sessoes_do_tenant(t.id, f"tenant suspenso: {motivo}")
        self.trilha.registrar(ator=ctx.ator, acao="tenant.suspenso", tenant_id=t.id, motivo=motivo)
        return t

    def restringir(self, ctx: Contexto, tenant_id: str, motivo: str) -> Tenant:
        self._exigir_plataforma(ctx, "tenant.restringir")
        t = self._tenant(tenant_id)
        self._transitar(t, EstadoTenant.RESTRITO, ctx, motivo)
        return t

    def reativar(self, ctx: Contexto, tenant_id: str, motivo: str) -> Tenant:
        self._exigir_plataforma(ctx, "tenant.reativar")
        if ctx.mfa_level not in ("otp", "forte"):
            self.trilha.registrar(
                ator=ctx.ator, acao="negado.tenant.reativar", tenant_id=tenant_id,
                resultado="negado", motivo="mfa_ausente",
            )
            raise MfaRequiredError("Reativação exige MFA.")
        t = self._tenant(tenant_id)
        self._transitar(t, EstadoTenant.ATIVO, ctx, motivo)
        self.trilha.registrar(ator=ctx.ator, acao="tenant.reativado", tenant_id=t.id, motivo=motivo)
        return t

    # ------------------------------------------------------------------ #
    # 4. Encerramento, retenção e descarte
    # ------------------------------------------------------------------ #
    def iniciar_encerramento(
        self, ctx: Contexto, tenant_id: str, motivo: str, aprovacoes: list[str] | None = None,
    ) -> Tenant:
        self._exigir_plataforma(ctx, "tenant.encerrar")
        self._exigir_dono(ctx, "tenant.encerrar")
        self._exigir_dupla_aprovacao(ctx, aprovacoes, "encerramento")
        t = self._tenant(tenant_id)
        self._transitar(t, EstadoTenant.ENCERRANDO, ctx, motivo)
        self._revogar_sessoes_do_tenant(t.id, "tenant em encerramento")
        self.trilha.registrar(ator=ctx.ator, acao="tenant.encerramento_iniciado", tenant_id=t.id, motivo=motivo)
        return t

    def _exigir_dupla_aprovacao(self, ctx: Contexto, aprovacoes, acao: str) -> None:
        aprovs = {a.strip().lower() for a in (aprovacoes or []) if a and a.strip()}
        aprovs.discard(ctx.ator.lower())
        if len(aprovs) < 2:
            self.trilha.registrar(
                ator=ctx.ator, acao=f"negado.{acao}", tenant_id=ctx.tenant_id,
                resultado="negado", motivo="aprovacao_dupla_insuficiente",
            )
            raise ApprovalRequiredError("Ação exige aprovação de dois atores distintos.")

    def exportar_dados(
        self, ctx: Contexto, tenant_id: str, motivo: str, aprovacoes: list[str] | None = None,
    ) -> dict:
        self._exigir_plataforma(ctx, "tenant.exportar")
        self._exigir_dono(ctx, "tenant.exportar")
        self._exigir_dupla_aprovacao(ctx, aprovacoes, "tenant.exportar")
        t = self._tenant(tenant_id)
        if t.estado not in (EstadoTenant.ATIVO, EstadoTenant.ENCERRANDO, EstadoTenant.RETENCAO):
            raise ConflictError("Estado do tenant não permite exportação.")

        conteudo = {
            "tenant": {"id": t.id, "nome": t.nome, "estado": t.estado.value},
            "usuarios": len(self.store.usuarios_do_tenant(t.id)),
            "modulos": sorted(k for k, v in t.modulos.items() if v["habilitado"]),
        }
        corpo = json.dumps(conteudo, sort_keys=True, ensure_ascii=False, default=str)
        pacote = {
            "tenant_id": t.id,
            "gerado_em": self.relogio.agora().isoformat(),
            "hash": hashlib.sha256(corpo.encode("utf-8")).hexdigest(),
            "conteudo": conteudo,
        }
        t.ultima_exportacao_em = self.relogio.agora()
        t.hash_exportacao = pacote["hash"]
        self.trilha.registrar(
            ator=ctx.ator, acao="tenant.exportacao", tenant_id=t.id, alvo=pacote["hash"],
            motivo=motivo, aprovadores=list(aprovacoes or []),
        )
        return pacote

    def selar_retencao(self, ctx: Contexto, tenant_id: str, motivo: str) -> Tenant:
        self._exigir_plataforma(ctx, "tenant.retencao")
        t = self._tenant(tenant_id)
        if not t.ultima_exportacao_em:
            raise ConflictError("Exportação final obrigatória antes da retenção.")
        self._transitar(t, EstadoTenant.RETENCAO, ctx, motivo)
        return t

    def descartar(self, ctx: Contexto, tenant_id: str, motivo: str) -> CertificadoDescarte:
        self._exigir_plataforma(ctx, "tenant.descartar")
        self._exigir_dono(ctx, "tenant.descartar")
        t = self._tenant(tenant_id)
        if t.estado != EstadoTenant.RETENCAO:
            raise InvalidTransitionError("Descarte só é permitido a partir da retenção.")
        if t.legal_hold:
            self.trilha.registrar(
                ator=ctx.ator, acao="negado.tenant.descartar", tenant_id=t.id,
                resultado="negado", motivo="legal_hold_ativo",
            )
            raise ConflictError("Legal hold ativo impede o descarte.")
        if not t.ultima_exportacao_em:
            raise ConflictError("Exportação final obrigatória antes do descarte.")

        from datetime import timedelta
        carencia = timedelta(days=int(t.retencao.get("carencia_pos_encerramento_dias", 30)))
        if self.relogio.agora() < t.ultima_exportacao_em + carencia:
            raise ConflictError("Prazo de carência antes do descarte ainda não vencido.")

        # descarte criptográfico
        chave = self.store.chaves.get(t.chave_id) if t.chave_id else None
        if chave is not None:
            chave.destruida_em = self.relogio.agora()
        destruidos = self._purgar_dados(t.id)
        self._transitar(t, EstadoTenant.DESCARTADO, ctx, motivo)
        t.descartado_em = self.relogio.agora()

        cert = CertificadoDescarte(
            id=novo_id("cd"), tenant_id=t.id, emitido_em=self.relogio.agora(),
            itens_destruidos=destruidos, hash_trilha=self.trilha.ultimo_hash(),
        )
        self.store.certificados[cert.id] = cert
        self.trilha.registrar(
            ator=ctx.ator, acao="tenant.descarte", tenant_id=t.id, alvo=cert.id,
            motivo=motivo, itens=destruidos,
        )
        return cert

    def _purgar_dados(self, tenant_id: str) -> list[str]:
        removidos: list[str] = []
        for nome, colecao in (
            ("usuarios", self.store.usuarios), ("convites", self.store.convites),
            ("sessoes", self.store.sessoes), ("grupos", self.store.grupos),
            ("concessoes", self.store.concessoes), ("politicas", self.store.politicas),
            ("campanhas", self.store.campanhas), ("itens_revisao", self.store.itens_revisao),
            ("breakglass", self.store.breakglass), ("eventos_sinteticos", self.store.eventos_sinteticos),
        ):
            alvos = [k for k, v in colecao.items()
                     if (getattr(v, "tenant_id", None) or (k if nome == "eventos_sinteticos" else "")) == tenant_id]
            for k in alvos:
                colecao.pop(k, None)
            if alvos:
                removidos.append(nome)
        return removidos

    # ------------------------------------------------------------------ #
    # 5. Canário de isolamento
    # ------------------------------------------------------------------ #
    def listar_eventos_sinteticos(self, ctx: Contexto) -> list[dict]:
        if ctx is None or not ctx.tenant_id:
            return []
        return [e for e in self.store.eventos_sinteticos.values() if e["tenant_id"] == ctx.tenant_id]

    def verificar_canario(self) -> bool:
        """Percorre todos os tenants: cada um só pode enxergar o próprio canário."""
        for tid, canario in self.store.eventos_sinteticos.items():
            ctx = Contexto(ator="canario@ori", papel="auditor", tenant_id=tid, ambiente="producao")
            vistos = self.listar_eventos_sinteticos(ctx)
            if any(v["tenant_id"] != tid for v in vistos):
                return False
        return True

    # ------------------------------------------------------------------ #
    # 6. Consultas de plataforma
    # ------------------------------------------------------------------ #
    def consultar(self, tabela: str, ctx: Contexto | None) -> list:
        if ctx is None or not ctx.tenant_id:
            return []
        mapa = {
            "usuarios": self.store.usuarios, "grupos": self.store.grupos,
            "concessoes": self.store.concessoes, "politicas": self.store.politicas,
            "campanhas": self.store.campanhas, "itens_revisao": self.store.itens_revisao,
            "breakglass": self.store.breakglass, "sessoes": self.store.sessoes,
        }
        colecao = mapa.get(tabela)
        if colecao is None:
            return []
        return [r for r in colecao.values() if getattr(r, "tenant_id", None) == ctx.tenant_id]

    def ingerir_evento(self, ctx: Contexto, tenant_id: str, evento: dict) -> dict:
        if ctx is None:
            raise DeniedError("Contexto obrigatório para ingestão.")
        if ctx.tenant_id != tenant_id:
            self.trilha.registrar(
                ator=ctx.ator, acao="negado.ingestao", tenant_id=tenant_id,
                resultado="negado", motivo="tenant_de_ingestao_divergente",
            )
            raise TenantIsolationError("Ingestão negada: endpoint pertence a outro tenant.")
        self.exigir(ctx, "COL-INGEST", "criar", tenant_id=tenant_id, ambiente=ctx.ambiente)
        self.trilha.registrar(
            ator=ctx.ator, acao="ingestao.evento", tenant_id=tenant_id, ambiente=ctx.ambiente,
            alvo=str(evento.get("id_evento", "")), motivo="ingestao aceita",
        )
        return {"aceito": True, "tenant_id": tenant_id}

    def processar_lote(self, ctx: Contexto | None, tenant_id: str, lote: list[dict]) -> dict:
        if ctx is None or not ctx.tenant_id:
            self.trilha.registrar(
                ator="worker", acao="negado.worker_sem_contexto", tenant_id=tenant_id,
                resultado="negado", motivo="contexto_de_tenant_ausente",
            )
            raise DeniedError("Worker não processa sem contexto de tenant.")
        if ctx.tenant_id != tenant_id:
            raise TenantIsolationError("Lote pertence a outro tenant.")
        return {"processados": len(lote), "tenant_id": tenant_id}

    def ler_dado_cifrado(self, tenant_id: str) -> dict:
        t = self._tenant(tenant_id)
        chave = self.store.chaves.get(t.chave_id) if t.chave_id else None
        if chave is None or chave.destruida_em is not None:
            self.trilha.registrar(
                ator="sistema", acao="negado.leitura_apos_descarte", tenant_id=tenant_id,
                resultado="negado", motivo="chave_destruida",
            )
            raise DeniedError("Dado indisponível: chave do tenant destruída.")
        return {"tenant_id": tenant_id, "chave": chave.id}

    def relatorio_agregado(self, ctx: Contexto, minimo_agregacao: int = 5) -> list[dict]:
        """Agregado de plataforma: nunca permite reconstruir indivíduo de tenant."""
        self._exigir_plataforma(ctx, "relatorio.agregado")
        if not ctx.is_owner:
            raise DeniedError("Relatório agregado restrito aos donos.")
        linhas = []
        for t in self.store.tenants.values():
            total = len(self.store.usuarios_do_tenant(t.id))
            if total >= minimo_agregacao:
                linhas.append({"tenant_id": t.id, "faixa": "acima_do_minimo", "valor": total})
            else:
                linhas.append({"tenant_id": None, "faixa": "oculto_por_agregacao", "valor": None})
        return linhas

    def listar_auditoria(self, ctx: Contexto, escopo: str = "tenant") -> list:
        if ctx is None:
            raise DeniedError("Contexto ausente.")
        if escopo == "plataforma":
            if ctx.papel != "platform_admin":
                self.trilha.registrar(
                    ator=ctx.ator, acao="negado.auditoria_plataforma", tenant_id=ctx.tenant_id,
                    resultado="negado", motivo="papel_sem_acesso_a_auditoria_de_plataforma",
                )
                raise DeniedError("Acesso negado à auditoria de plataforma.")
            return [e.to_dict() for e in self.store.auditoria]
        if not ctx.tenant_id:
            raise DeniedError("Auditoria de tenant exige contexto de tenant.")
        self.exigir(ctx, "PLT-NTA", "ver", tenant_id=ctx.tenant_id, ambiente=ctx.ambiente)
        return [e.to_dict() for e in self.store.auditoria if e.tenant_id == ctx.tenant_id]