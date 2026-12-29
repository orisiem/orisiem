"""Módulos por tenant: habilitação, dependências, congelamento, cotas."""
from __future__ import annotations

from datetime import timedelta

from .catalog import (
    CARENCIA_MODULO_DIAS,
    METRICAS_COTA,
    MODULOS,
    dependentes_de,
    fechar_dependencias,
    ordem_dependencias,
)
from .errors import ConflictError, NotFoundError, ValidationError
from .models import Contexto, EstadoTenant, Tenant


class ModulesMixin:
    # ------------------------------------------------------------------ #
    def _hab(self, t: Tenant, modulo: str, ambiente: str) -> bool:
        reg = t.modulos.get(f"{modulo}@{ambiente}")
        return bool(reg and reg["habilitado"])

    def _reg_vazio(self, motivo: str) -> dict:
        return {
            "habilitado": False, "congelado": False, "congelado_em": None,
            "descarte_previsto_em": None, "dados_descartados": False, "motivo": motivo,
        }

    # ------------------------------------------------------------------ #
    def habilitar_modulo(
        self, ctx: Contexto, tenant_id: str, modulo: str, ambiente: str | None = None,
        *, motivo: str = "", habilitar_dependencias: bool = False,
    ) -> dict:
        ambiente = ambiente or ctx.ambiente
        self.exigir(ctx, "PLT-NTA", "administrar", tenant_id=tenant_id, ambiente=ambiente)
        t = self._tenant(tenant_id)
        if modulo not in MODULOS:
            raise ValidationError(f"Módulo inexistente: {modulo}.")
        if ambiente not in t.ambientes:
            raise ValidationError(f"Ambiente inválido para o tenant: {ambiente}.")

        # Fechamento transitivo: o módulo pedido + todas as suas dependências.
        closure = fechar_dependencias([modulo])
        faltando = [m for m in closure if m != modulo and not self._hab(t, m, ambiente)]

        if faltando and not habilitar_dependencias:
            self.trilha.registrar(
                ator=ctx.ator, acao="negado.modulo.habilitar", tenant_id=tenant_id,
                ambiente=ambiente, alvo=modulo, resultado="negado",
                motivo="dependencias_nao_habilitadas", dependencias=faltando,
            )
            raise ConflictError("Dependências não habilitadas.", dependencias=faltando)

        if faltando:
            for dep in ordem_dependencias(faltando):
                if dep == modulo or self._hab(t, dep, ambiente):
                    continue
                self._ligar(t, dep, ambiente, ctx, f"dependencia de {modulo}")

        self._ligar(t, modulo, ambiente, ctx, motivo or "habilitacao")
        return t.modulos[f"{modulo}@{ambiente}"]

    def _ligar(self, t: Tenant, modulo: str, ambiente: str, ctx: Contexto, motivo: str) -> None:
        t.modulos[f"{modulo}@{ambiente}"] = {
            "habilitado": True, "congelado": False, "congelado_em": None,
            "descarte_previsto_em": None, "dados_descartados": False, "motivo": motivo,
        }
        self.trilha.registrar(
            ator=ctx.ator, acao="modulo.habilitado", tenant_id=t.id, ambiente=ambiente,
            alvo=modulo, motivo=motivo,
        )

    # ------------------------------------------------------------------ #
    def desabilitar_modulo(
        self, ctx: Contexto, tenant_id: str, modulo: str, ambiente: str | None = None,
        *, motivo: str = "", cascata: bool = False,
    ) -> dict:
        ambiente = ambiente or ctx.ambiente
        self.exigir(ctx, "PLT-NTA", "administrar", tenant_id=tenant_id, ambiente=ambiente)
        t = self._tenant(tenant_id)
        if modulo not in MODULOS:
            raise ValidationError(f"Módulo inexistente: {modulo}.")

        reg = t.modulos.get(f"{modulo}@{ambiente}")
        if not reg or not reg.get("habilitado"):
            # Idempotente: desabilitar o que já está desabilitado não é erro.
            self.trilha.registrar(
                ator=ctx.ator, acao="modulo.desabilitar_sem_efeito", tenant_id=tenant_id,
                ambiente=ambiente, alvo=modulo, motivo=motivo or "modulo ja desabilitado",
            )
            return reg if reg is not None else self._reg_vazio(motivo or "nao habilitado")

        impactados = [d for d in dependentes_de(modulo) if self._hab(t, d, ambiente)]
        if impactados and not cascata:
            self.trilha.registrar(
                ator=ctx.ator, acao="negado.modulo.desabilitar", tenant_id=tenant_id,
                ambiente=ambiente, alvo=modulo, resultado="negado",
                motivo="dependentes_habilitados", dependentes=impactados,
            )
            raise ConflictError("Existem módulos dependentes habilitados.", dependentes=impactados)

        for d in impactados:
            self._congelar(t, d, ambiente, ctx, f"cascata de {modulo}")
        self._congelar(t, modulo, ambiente, ctx, motivo or "desabilitacao")
        return t.modulos[f"{modulo}@{ambiente}"]

    def _congelar(self, t: Tenant, modulo: str, ambiente: str, ctx: Contexto, motivo: str) -> None:
        agora = self.relogio.agora()
        t.modulos[f"{modulo}@{ambiente}"] = {
            "habilitado": False,
            "congelado": True,
            "congelado_em": agora,
            "descarte_previsto_em": agora + timedelta(days=CARENCIA_MODULO_DIAS),
            "dados_descartados": False,
            "motivo": motivo,
        }
        self.trilha.registrar(
            ator=ctx.ator, acao="modulo.congelado", tenant_id=t.id, ambiente=ambiente,
            alvo=modulo, motivo=motivo, carencia_dias=CARENCIA_MODULO_DIAS,
        )

    def reativar_modulo(
        self, ctx: Contexto, tenant_id: str, modulo: str, ambiente: str | None = None,
        *, motivo: str = "",
    ) -> dict:
        ambiente = ambiente or ctx.ambiente
        self.exigir(ctx, "PLT-NTA", "administrar", tenant_id=tenant_id, ambiente=ambiente)
        t = self._tenant(tenant_id)
        reg = t.modulos.get(f"{modulo}@{ambiente}")
        if not reg or not reg.get("congelado"):
            raise ConflictError("Módulo não está congelado.")
        if reg["dados_descartados"]:
            raise ConflictError("Dados do módulo já foram descartados; é necessário reingestão.")
        if self.relogio.agora() >= reg["descarte_previsto_em"]:
            raise ConflictError("Carência vencida: reative antes do descarte.")
        self._ligar(t, modulo, ambiente, ctx, motivo or "reativacao dentro da carencia")
        return t.modulos[f"{modulo}@{ambiente}"]

    def processar_carencias(self, ctx: Contexto) -> list[dict]:
        """Descarta dados de módulos cujo prazo de carência venceu (auditado)."""
        self._exigir_plataforma(ctx, "modulo.processar_carencias")
        descartados: list[dict] = []
        agora = self.relogio.agora()
        for t in self.store.tenants.values():
            for chave, reg in t.modulos.items():
                if not reg.get("congelado") or reg.get("dados_descartados"):
                    continue
                previsto = reg.get("descarte_previsto_em")
                if previsto is None or agora >= previsto:
                    modulo, _, ambiente = chave.partition("@")
                    reg["dados_descartados"] = True
                    self.trilha.registrar(
                        ator=ctx.ator, acao="modulo.descarte_dados", tenant_id=t.id,
                        ambiente=ambiente, alvo=modulo, motivo="carencia vencida",
                    )
                    descartados.append({"tenant_id": t.id, "modulo": modulo, "ambiente": ambiente})
        return descartados

    # ------------------------------------------------------------------ #
    # Cotas
    # ------------------------------------------------------------------ #
    def definir_cota(
        self, ctx: Contexto, tenant_id: str, metrica: str, limite: int, ambiente: str | None = None,
    ) -> dict:
        ambiente = ambiente or ctx.ambiente
        self.exigir(ctx, "PLT-NTA", "administrar", tenant_id=tenant_id, ambiente=ambiente)
        if metrica not in METRICAS_COTA:
            raise ValidationError(f"Métrica inválida: {metrica}.")
        if int(limite) <= 0:
            raise ValidationError("Limite deve ser positivo.")
        t = self._tenant(tenant_id)
        if ambiente not in t.cotas:
            raise ValidationError(f"Ambiente inválido para o tenant: {ambiente}.")
        cota = t.cotas[ambiente][metrica]
        anterior = cota["limite"]
        cota["limite"] = int(limite)
        self.trilha.registrar(
            ator=ctx.ator, acao="cota.alterada", tenant_id=tenant_id, ambiente=ambiente,
            alvo=metrica, motivo="ajuste de cota", de=anterior, para=int(limite),
        )
        return cota

    def registrar_consumo(
        self, tenant_id: str, metrica: str, quantidade: int, ambiente: str | None = None,
    ) -> dict:
        t = self._tenant(tenant_id)
        ambiente = ambiente or t.ambientes[0]
        if metrica not in METRICAS_COTA or ambiente not in t.cotas:
            raise NotFoundError("Métrica ou ambiente inexistente.", metrica=metrica)
        cota = t.cotas[ambiente][metrica]
        cota["consumo"] += int(quantidade)
        limite = cota["limite"]
        if cota["consumo"] > limite:
            cota["excedido"] += 1
            nivel = "estrangulado"          # fila, nunca descarte
            if cota["excedido"] >= 3 and t.estado == EstadoTenant.ATIVO:
                t.estado = EstadoTenant.RESTRITO
                t.estado_desde = self.relogio.agora()
                self.trilha.registrar(
                    ator="sistema", acao="tenant.restrito_por_cota", tenant_id=tenant_id,
                    ambiente=ambiente, motivo="cota excedida de forma persistente", metrica=metrica,
                )
        elif cota["consumo"] >= 0.8 * limite:
            nivel = "alerta_80"
        else:
            nivel = "ok"
        return {"nivel": nivel, "estrangulado": nivel == "estrangulado",
                "consumo": cota["consumo"], "limite": limite}