"""Sincronia entre modulos: relogio logico, vetor de versao, conflito e cursor."""
import json

from .armazenamento import agora


class Sincronia:
    def __init__(self, banco, auditoria, validador, portao):
        self.banco = banco
        self.auditoria = auditoria
        self.validador = validador
        self.portao = portao

    # ---------- relogio logico ----------
    def _proximo_relogio(self, ctx):
        self.banco.executar(
            "INSERT INTO relogio_logico (tenant_id, valor) VALUES (?, 1) "
            "ON CONFLICT(tenant_id) DO UPDATE SET valor = valor + 1",
            (ctx.tenant_id,),
        )
        return self.banco.um("SELECT valor FROM relogio_logico WHERE tenant_id=?",
                             (ctx.tenant_id,))["valor"]

    @staticmethod
    def _decidir(rel_a, mod_a, rel_b, mod_b):
        """Vencedor deterministico: maior relogio; empate desempata pelo nome do modulo."""
        return (rel_a, mod_a) >= (rel_b, mod_b)

    def _ler_bruto(self, ctx, objeto, objeto_id):
        return self.banco.um(
            "SELECT * FROM registros WHERE tenant_id=? AND objeto=? AND objeto_id=?",
            (ctx.tenant_id, objeto, objeto_id),
        )

    @staticmethod
    def _hidratar(linha):
        if linha is None:
            return None
        return {
            "tenant_id": linha["tenant_id"],
            "objeto": linha["objeto"],
            "objeto_id": linha["objeto_id"],
            "versao": linha["versao"],
            "vetor": json.loads(linha["vetor"]),
            "modulo_origem": linha["modulo_origem"],
            "relogio": linha["relogio"],
            "payload": json.loads(linha["payload"]),
            "atualizado_em": linha["atualizado_em"],
        }

    def _conflito(self, ctx, objeto, objeto_id, vencedor, perdedor):
        self.banco.executar(
            "INSERT INTO conflitos (tenant_id, objeto, objeto_id, vencedor_modulo, "
            "vencedor_relogio, perdedor_modulo, perdedor_relogio, decidido_em) "
            "VALUES (?,?,?,?,?,?,?,?)",
            (ctx.tenant_id, objeto, objeto_id, vencedor[1], vencedor[0], perdedor[1],
             perdedor[0], agora()),
        )
        self.auditoria.registrar(
            ctx.tenant_id, ctx.ator, "sync.conflito", f"{objeto}:{objeto_id}",
            detalhe={"vencedor": vencedor[1], "perdedor": perdedor[1],
                     "regra": "ultima_escrita_valida_vence"},
        )

    # ---------- leitura e escrita ----------
    def ler(self, ctx, objeto, objeto_id):
        linha = self._ler_bruto(ctx, objeto, objeto_id)
        if linha is None:
            alheio = self.banco.um(
                "SELECT tenant_id FROM registros WHERE objeto=? AND objeto_id=? AND tenant_id<>? LIMIT 1",
                (objeto, objeto_id, ctx.tenant_id),
            )
            if alheio:
                self.portao.violacao(ctx, "sync.idor_cross_tenant",
                                     f"registro {objeto}:{objeto_id} pertence a outro tenant",
                                     alvo=f"{objeto}:{objeto_id}")
        return self._hidratar(linha)

    def escrever(self, ctx, modulo, objeto, objeto_id, payload, relogio=None):
        self.validador.validar(ctx, objeto, payload, 1, origem=modulo)
        atual = self._ler_bruto(ctx, objeto, objeto_id)
        relogio_novo = self._proximo_relogio(ctx) if relogio is None else int(relogio)
        vetor = json.loads(atual["vetor"]) if atual else {}
        vetor[modulo] = vetor.get(modulo, 0) + 1
        versao = sum(vetor.values())
        with self.banco.transacao():
            if atual and not self._decidir(relogio_novo, modulo, atual["relogio"],
                                           atual["modulo_origem"]):
                self._conflito(ctx, objeto, objeto_id,
                               (atual["relogio"], atual["modulo_origem"]),
                               (relogio_novo, modulo))
                self.auditoria.registrar(
                    ctx.tenant_id, ctx.ator, "sync.escrita_descartada",
                    f"{objeto}:{objeto_id}", resultado="negado",
                    detalhe={
                        "tenant_id": ctx.tenant_id,
                        "entidade": f"{objeto}:{objeto_id}",
                        "modulo_origem": modulo,
                        "modulo_vencedor": atual["modulo_origem"],
                        "relogio_descartado": relogio_novo,
                        "relogio_vencedor": atual["relogio"],
                        "versao_descartada": versao,
                        "versao_vencedora": atual["versao"],
                        "vetor_descartado": vetor,
                        "vetor_vencedor": json.loads(atual["vetor"]),
                        "motivo": "relogio_menor_que_ultima_escrita_valida",
                    },
                )
                return self._hidratar(atual)
            if atual and atual["modulo_origem"] != modulo:
                self._conflito(ctx, objeto, objeto_id,
                               (relogio_novo, modulo),
                               (atual["relogio"], atual["modulo_origem"]))
            self.banco.executar(
                "INSERT INTO registros (tenant_id, objeto, objeto_id, versao, vetor, "
                "modulo_origem, relogio, payload, atualizado_em) VALUES (?,?,?,?,?,?,?,?,?) "
                "ON CONFLICT(tenant_id, objeto, objeto_id) DO UPDATE SET versao=excluded.versao, "
                "vetor=excluded.vetor, modulo_origem=excluded.modulo_origem, "
                "relogio=excluded.relogio, payload=excluded.payload, atualizado_em=excluded.atualizado_em",
                (ctx.tenant_id, objeto, objeto_id, versao,
                 json.dumps(vetor, sort_keys=True), modulo, relogio_novo,
                 json.dumps(payload, sort_keys=True, ensure_ascii=False), agora()),
            )
            self.auditoria.registrar(ctx.tenant_id, ctx.ator, "sync.escrita",
                                     f"{objeto}:{objeto_id}",
                                     detalhe={"modulo": modulo, "versao": versao,
                                              "relogio": relogio_novo})
        return self._hidratar(self._ler_bruto(ctx, objeto, objeto_id))

    # ---------- sincronizacao incremental por cursor ----------
    def mudancas_desde(self, ctx, modulo, objeto=None, limite=200):
        chave = objeto or "*"
        topico_cursor = f"sync.{chave}"
        linha = self.banco.um(
            "SELECT ultimo_id FROM cursores WHERE tenant_id=? AND modulo=? AND topico=?",
            (ctx.tenant_id, modulo, topico_cursor),
        )
        cursor = linha["ultimo_id"] if linha else 0
        if objeto:
            linhas = self.banco.consultar(
                "SELECT * FROM registros WHERE tenant_id=? AND objeto=? AND relogio>? "
                "ORDER BY relogio ASC LIMIT ?",
                (ctx.tenant_id, objeto, cursor, limite),
            )
        else:
            linhas = self.banco.consultar(
                "SELECT * FROM registros WHERE tenant_id=? AND relogio>? ORDER BY relogio ASC LIMIT ?",
                (ctx.tenant_id, cursor, limite),
            )
        if linhas:
            ultimo = linhas[-1]["relogio"]
            self.banco.executar(
                "INSERT INTO cursores (tenant_id, modulo, topico, ultimo_id, atualizado_em) "
                "VALUES (?,?,?,?,?) ON CONFLICT(tenant_id, modulo, topico) "
                "DO UPDATE SET ultimo_id=excluded.ultimo_id, atualizado_em=excluded.atualizado_em",
                (ctx.tenant_id, modulo, topico_cursor, ultimo, agora()),
            )
            self.auditoria.registrar(ctx.tenant_id, ctx.ator, "sync.consumido", topico_cursor,
                                     detalhe={"modulo": modulo, "lote": len(linhas),
                                              "cursor": ultimo})
        return [self._hidratar(item) for item in linhas]

    def saude(self, ctx):
        registros = self.banco.um("SELECT COUNT(*) AS qtd FROM registros WHERE tenant_id=?",
                                  (ctx.tenant_id,))["qtd"]
        conflitos = self.banco.um("SELECT COUNT(*) AS qtd FROM conflitos WHERE tenant_id=?",
                                  (ctx.tenant_id,))["qtd"]
        relogio = self.banco.um("SELECT valor FROM relogio_logico WHERE tenant_id=?",
                                (ctx.tenant_id,))
        cursores = self.banco.consultar(
            "SELECT modulo, topico, ultimo_id, atualizado_em FROM cursores WHERE tenant_id=? "
            "ORDER BY modulo, topico",
            (ctx.tenant_id,),
        )
        return {"registros": registros, "conflitos": conflitos,
                "relogio": relogio["valor"] if relogio else 0, "cursores": cursores}