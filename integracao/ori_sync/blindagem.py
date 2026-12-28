"""Portao de contexto, sessao fixa, cache por tenant e exportacao blindada."""
import json

from .armazenamento import agora
from .erros import (
    ContextoAusente,
    ContextoInvalido,
    ErroChaveSemTenant,
    ViolacaoIsolamento,
)
from .tenant import TenantContext


class Portao:
    """Todo ponto de entrada passa aqui: valida, audita e nega o que resta."""

    def __init__(self, iam, auditoria):
        self.iam = iam
        self.auditoria = auditoria

    def abrir(self, ctx, acao, alvo=None):
        if ctx is None or not isinstance(ctx, TenantContext):
            self.auditoria.registrar(None, "desconhecido", acao, alvo, resultado="negado",
                                     detalhe={"motivo": "chamada entre modulos sem TenantContext"})
            raise ContextoAusente("chamada entre modulos sem TenantContext")
        try:
            self.iam.verificar(ctx)
        except ContextoInvalido as exc:
            self.auditoria.registrar(ctx.tenant_id, ctx.ator, acao, alvo, resultado="negado",
                                     detalhe={"motivo": exc.mensagem})
            raise
        self.auditoria.registrar(ctx.tenant_id, ctx.ator, acao, alvo, resultado="ok")
        return ctx

    def violacao(self, ctx, acao, motivo, alvo=None, excecao=None):
        self.auditoria.registrar(
            getattr(ctx, "tenant_id", None), getattr(ctx, "ator", None), acao, alvo,
            resultado="negado",
            detalhe={"motivo": motivo, "escopo": getattr(ctx, "escopo", None)},
        )
        raise (excecao or ViolacaoIsolamento)(motivo)


class SessaoTenant:
    """Sessao amarrada a um unico tenant: troca de contexto no meio do caminho e violacao."""

    def __init__(self, portao, ctx):
        self.portao = portao
        self.auditoria = portao.auditoria
        self.ctx = self.portao.abrir(ctx, "sessao.abrir")
        self.tenant_fixo = self.ctx.tenant_id

    def usar(self, ctx):
        if ctx is None or not isinstance(ctx, TenantContext):
            self.auditoria.registrar(self.tenant_fixo, "desconhecido", "sessao.contexto_ausente",
                                     self.tenant_fixo, resultado="negado",
                                     detalhe={"motivo": "uso de sessao sem contexto"})
            raise ContextoAusente("uso de sessao sem TenantContext")
        try:
            self.portao.iam.verificar(ctx)
        except ContextoInvalido as exc:
            self.auditoria.registrar(ctx.tenant_id, ctx.ator, "sessao.contexto_invalido",
                                     self.tenant_fixo, resultado="negado",
                                     detalhe={"motivo": exc.mensagem})
            raise
        if ctx.tenant_id != self.tenant_fixo:
            self.portao.violacao(
                ctx, "sessao.troca_tenant",
                f"contexto de {ctx.tenant_id} apresentado em sessao de {self.tenant_fixo}",
                alvo=self.tenant_fixo,
            )
        self.ctx = ctx
        self.auditoria.registrar(ctx.tenant_id, ctx.ator, "sessao.uso", self.tenant_fixo)
        return ctx


class CacheTenant:
    """Cache interno com chave sempre qualificada pelo tenant do contexto."""

    SEP = "|"

    def __init__(self, banco, auditoria, portao):
        self.banco = banco
        self.auditoria = auditoria
        self.portao = portao

    def montar_chave(self, ctx, chave):
        return f"{ctx.tenant_id}{self.SEP}{chave}"

    def definir(self, ctx, chave, valor):
        completa = self.montar_chave(ctx, chave)
        self.banco.executar(
            "INSERT INTO cache (tenant_id, chave, valor, criado_em) VALUES (?,?,?,?) "
            "ON CONFLICT(tenant_id, chave) DO UPDATE SET valor=excluded.valor, criado_em=excluded.criado_em",
            (ctx.tenant_id, completa, json.dumps(valor, ensure_ascii=False, default=str), agora()),
        )
        self.auditoria.registrar(ctx.tenant_id, ctx.ator, "cache.definido", chave)
        return completa

    def obter(self, ctx, chave):
        completa = self.montar_chave(ctx, chave)
        linha = self.banco.um("SELECT valor FROM cache WHERE tenant_id=? AND chave=?",
                              (ctx.tenant_id, completa))
        return json.loads(linha["valor"]) if linha else None

    def obter_por_chave_completa(self, ctx, chave_completa):
        if not chave_completa or self.SEP not in str(chave_completa):
            self.portao.violacao(ctx, "cache.chave_sem_tenant",
                                 "chave de cache sem prefixo de tenant",
                                 alvo=chave_completa, excecao=ErroChaveSemTenant)
        prefixo, _, _ = str(chave_completa).partition(self.SEP)
        if prefixo != ctx.tenant_id:
            self.portao.violacao(ctx, "cache.chave_outro_tenant",
                                 f"chave de cache pertence ao tenant {prefixo}",
                                 alvo=chave_completa)
        linha = self.banco.um("SELECT valor FROM cache WHERE tenant_id=? AND chave=?",
                              (ctx.tenant_id, chave_completa))
        return json.loads(linha["valor"]) if linha else None


class Exportador:
    """Exportacao que so aceita registros do tenant do contexto."""

    def __init__(self, banco, auditoria, portao, indice):
        self.banco = banco
        self.auditoria = auditoria
        self.portao = portao
        self.indice = indice

    def exportar(self, ctx, itens=None, tipos=None, tenant_alvo=None):
        if tenant_alvo is not None and tenant_alvo != ctx.tenant_id:
            self.portao.violacao(ctx, "export.tenant_alvo_divergente",
                                 f"exportacao solicitada para outro tenant: {tenant_alvo}",
                                 alvo=str(tenant_alvo))
        if itens is None:
            itens = self.indice.coletar(ctx, tipos)
        for item in itens:
            if not isinstance(item, dict) or item.get("tenant_id") != ctx.tenant_id:
                self.portao.violacao(ctx, "export.registro_alheio",
                                     "registro de outro tenant na exportacao",
                                     alvo=str(item.get("entidade_id") or item.get("id")))
        pacote = {"tenant_id": ctx.tenant_id, "gerado_em": agora(),
                  "total": len(itens), "itens": itens}
        self.auditoria.registrar(ctx.tenant_id, ctx.ator, "export.concluido", ctx.tenant_id,
                                 detalhe={"total": len(itens),
                                          "tipos": list(tipos) if tipos else "todos"})
        return pacote