"""Indice de entidades do tenant: base para todo modulo usar os dados do proprio tenant."""
import hashlib
import json

from .armazenamento import agora
from .erros import EsquemaInvalido


class IndiceEntidades:
    TIPOS = ("ativo", "identidade", "indicador", "caso", "achado", "alerta")

    def __init__(self, banco, auditoria, portao, validador=None):
        self.banco = banco
        self.auditoria = auditoria
        self.portao = portao
        self.validador = validador

    @staticmethod
    def _hidratar(linha):
        return {
            "tenant_id": linha["tenant_id"], "tipo": linha["tipo"],
            "entidade_id": linha["entidade_id"], "nome": linha["nome"],
            "atributos": json.loads(linha["atributos"]), "risco": linha["risco"],
            "versao": linha["versao"], "atualizado_em": linha["atualizado_em"],
        }

    def indexar(self, ctx, tipo, entidade_id, nome, atributos=None, risco=0.0, origem="indice"):
        if tipo not in self.TIPOS:
            self.portao.violacao(ctx, "indice.tipo_invalido", f"tipo fora do indice: {tipo}",
                                 alvo=str(tipo), excecao=EsquemaInvalido)
        existente = self.banco.um(
            "SELECT versao FROM entidades WHERE tenant_id=? AND tipo=? AND entidade_id=?",
            (ctx.tenant_id, tipo, entidade_id),
        )
        versao = (existente["versao"] + 1) if existente else 1
        with self.banco.transacao():
            self.banco.executar(
                "INSERT INTO entidades (tenant_id, tipo, entidade_id, nome, atributos, risco, "
                "versao, atualizado_em) VALUES (?,?,?,?,?,?,?,?) "
                "ON CONFLICT(tenant_id, tipo, entidade_id) DO UPDATE SET nome=excluded.nome, "
                "atributos=excluded.atributos, risco=excluded.risco, versao=excluded.versao, "
                "atualizado_em=excluded.atualizado_em",
                (ctx.tenant_id, tipo, entidade_id, nome,
                 json.dumps(atributos or {}, sort_keys=True, ensure_ascii=False),
                 float(risco), versao, agora()),
            )
            self.auditoria.registrar(ctx.tenant_id, ctx.ator, "indice.indexado",
                                     f"{tipo}:{entidade_id}",
                                     detalhe={"versao": versao, "origem": origem})
        return versao

    def relacionar(self, ctx, origem, destino, relacao):
        with self.banco.transacao():
            self.banco.executar(
                "INSERT INTO relacoes (tenant_id, origem_tipo, origem_id, destino_tipo, destino_id, "
                "relacao, criado_em) VALUES (?,?,?,?,?,?,?) "
                "ON CONFLICT(tenant_id, origem_tipo, origem_id, destino_tipo, destino_id, relacao) "
                "DO NOTHING",
                (ctx.tenant_id, origem[0], origem[1], destino[0], destino[1], relacao, agora()),
            )
            self.auditoria.registrar(ctx.tenant_id, ctx.ator, "indice.relacao",
                                     f"{origem[0]}:{origem[1]}->{destino[0]}:{destino[1]}",
                                     detalhe={"relacao": relacao})

    def obter(self, ctx, tipo, entidade_id):
        linha = self.banco.um(
            "SELECT * FROM entidades WHERE tenant_id=? AND tipo=? AND entidade_id=?",
            (ctx.tenant_id, tipo, entidade_id),
        )
        if linha is None:
            alheio = self.banco.um(
                "SELECT tenant_id FROM entidades WHERE tipo=? AND entidade_id=? AND tenant_id<>? LIMIT 1",
                (tipo, entidade_id, ctx.tenant_id),
            )
            if alheio:
                self.portao.violacao(ctx, "indice.idor_cross_tenant",
                                     f"objeto {tipo}:{entidade_id} pertence a outro tenant",
                                     alvo=f"{tipo}:{entidade_id}")
            self.auditoria.registrar(ctx.tenant_id, ctx.ator, "indice.obter",
                                     f"{tipo}:{entidade_id}", resultado="vazio",
                                     detalhe={"encontrado": False})
            return None
        self.auditoria.registrar(ctx.tenant_id, ctx.ator, "indice.obter",
                                 f"{tipo}:{entidade_id}", detalhe={"encontrado": True})
        return self._hidratar(linha)

    def buscar(self, ctx, termo, tipos=None, limite=50):
        like = f"%{termo}%"
        if tipos:
            marcas = ",".join("?" for _ in tipos)
            sql = (f"SELECT * FROM entidades WHERE tenant_id=? AND nome LIKE ? AND tipo IN ({marcas}) "
                   "ORDER BY risco DESC, nome ASC LIMIT ?")
            params = (ctx.tenant_id, like, *tipos, limite)
        else:
            sql = ("SELECT * FROM entidades WHERE tenant_id=? AND nome LIKE ? "
                   "ORDER BY risco DESC, nome ASC LIMIT ?")
            params = (ctx.tenant_id, like, limite)
        linhas = self.banco.consultar(sql, params)
        self.auditoria.registrar(ctx.tenant_id, ctx.ator, "indice.buscar", termo,
                                 detalhe={"resultados": len(linhas),
                                          "tipos": list(tipos) if tipos else "todos"})
        return [self._hidratar(linha) for linha in linhas]

    def coletar(self, ctx, tipos=None):
        if tipos:
            marcas = ",".join("?" for _ in tipos)
            linhas = self.banco.consultar(
                f"SELECT * FROM entidades WHERE tenant_id=? AND tipo IN ({marcas}) "
                "ORDER BY tipo, entidade_id",
                (ctx.tenant_id, *tipos),
            )
        else:
            linhas = self.banco.consultar(
                "SELECT * FROM entidades WHERE tenant_id=? ORDER BY tipo, entidade_id",
                (ctx.tenant_id,),
            )
        return [self._hidratar(linha) for linha in linhas]

    def vinculos(self, ctx, tipo, entidade_id):
        linhas = self.banco.consultar(
            "SELECT origem_tipo, origem_id, destino_tipo, destino_id, relacao FROM relacoes "
            "WHERE tenant_id=? AND ((origem_tipo=? AND origem_id=?) OR (destino_tipo=? AND destino_id=?)) "
            "ORDER BY relacao",
            (ctx.tenant_id, tipo, entidade_id, tipo, entidade_id),
        )
        return [dict(linha) for linha in linhas]

    def enriquecer_alerta(self, ctx, alerta):
        enriquecido = dict(alerta)
        risco = 0.0
        vinculos = []
        tipo = alerta.get("entidade_tipo") or "ativo"
        entidade_id = alerta.get("entidade_id")
        if entidade_id:
            registro = self.obter(ctx, tipo, entidade_id)
            if registro:
                risco = float(registro["risco"])
            vinculos = self.vinculos(ctx, tipo, entidade_id)
        enriquecido["risco_entidade"] = risco
        enriquecido["vinculos"] = vinculos
        enriquecido["enriquecido_por"] = "risco_entidade"
        self.auditoria.registrar(ctx.tenant_id, ctx.ator, "indice.enriquecimento",
                                 f"alerta:{alerta.get('id')}",
                                 detalhe={"risco": risco, "vinculos": len(vinculos)})
        return enriquecido

    def busca_federada(self, ctx, termo, finalidade=None, agregado=False):
        if not agregado:
            return {"modo": "tenant", "tenant_id": ctx.tenant_id,
                    "itens": self.buscar(ctx, termo)}
        if not ctx.tem_escopo("plataforma") or not finalidade:
            self.portao.violacao(ctx, "federada.agregado_negado",
                                 "agregado anonimizado exige escopo plataforma e finalidade registrada",
                                 alvo=termo)
        linhas = self.banco.consultar(
            "SELECT tenant_id, tipo, COUNT(*) AS qtd FROM entidades "
            "WHERE nome LIKE ? OR atributos LIKE ? GROUP BY tenant_id, tipo ORDER BY tenant_id, tipo",
            (f"%{termo}%", f"%{termo}%"),
        )
        grupos = []
        for linha in linhas:
            rotulo = "anon-" + hashlib.sha256(
                ("rotulo:" + linha["tenant_id"]).encode("utf-8")).hexdigest()[:10]
            grupos.append({"tenant_anonimo": rotulo, "tipo": linha["tipo"], "qtd": linha["qtd"]})
        self.auditoria.registrar(ctx.tenant_id, ctx.ator, "federada.agregado_autorizado", termo,
                                 detalhe={"finalidade": finalidade, "grupos": len(grupos)})
        return {"modo": "agregado_anonimizado", "finalidade": finalidade, "termo": termo,
                "grupos": grupos, "conteudo_incluido": False}