"""Barramento de eventos interno: outbox transacional, dedup, DLQ e replay."""
import json

from .armazenamento import agora, agora_dt, para_dt
from .erros import EsquemaInvalido


class Barramento:
    def __init__(self, banco, auditoria, validador, portao, tentativas_max=3):
        self.banco = banco
        self.auditoria = auditoria
        self.validador = validador
        self.portao = portao
        self.tentativas_max = tentativas_max

    # ---------- publicacao ----------
    def normalizar_topico(self, ctx, topico):
        if "/" in topico:
            prefixo, _, resto = topico.partition("/")
            if prefixo != ctx.tenant_id:
                self.portao.violacao(ctx, "evento.topico_outro_tenant",
                                     f"topico qualificado por tenant distinto: {prefixo}", alvo=topico)
            return resto
        return topico

    def publicar(self, ctx, topico, payload, chave_dedup, esquema, modulo_origem, versao=1):
        """Publica dentro da transacao do modulo: o evento so sai se a transacao gravar."""
        self.validador.validar(ctx, esquema, payload, versao, origem=modulo_origem)
        with self.banco.transacao():
            duplicado = self.banco.um(
                "SELECT chave FROM dedup WHERE tenant_id=? AND chave=?",
                (ctx.tenant_id, chave_dedup),
            )
            if duplicado:
                self.auditoria.registrar(ctx.tenant_id, ctx.ator, "evento.duplicado", topico,
                                         detalhe={"chave": chave_dedup, "modulo": modulo_origem})
                return None, False
            self.banco.executar(
                "INSERT INTO dedup (tenant_id, chave, primeira_em) VALUES (?,?,?)",
                (ctx.tenant_id, chave_dedup, agora()),
            )
            cur = self.banco.executar(
                "INSERT INTO outbox (tenant_id, topico, chave_dedup, esquema, esquema_versao, "
                "payload, modulo_origem, status, tentativas, criado_em) "
                "VALUES (?,?,?,?,?,?,?,'pendente',0,?)",
                (ctx.tenant_id, topico, chave_dedup, esquema, int(versao),
                 json.dumps(payload, sort_keys=True, ensure_ascii=False), modulo_origem, agora()),
            )
            self.auditoria.registrar(ctx.tenant_id, ctx.ator, "evento.publicado", topico,
                                     detalhe={"outbox_id": cur.lastrowid, "chave": chave_dedup,
                                              "modulo": modulo_origem})
            return cur.lastrowid, True

    # ---------- consumo ----------
    def _cursor(self, ctx, modulo, topico):
        linha = self.banco.um(
            "SELECT ultimo_id FROM cursores WHERE tenant_id=? AND modulo=? AND topico=?",
            (ctx.tenant_id, modulo, topico),
        )
        return linha["ultimo_id"] if linha else 0

    def _definir_cursor(self, ctx, modulo, topico, valor):
        self.banco.executar(
            "INSERT INTO cursores (tenant_id, modulo, topico, ultimo_id, atualizado_em) "
            "VALUES (?,?,?,?,?) ON CONFLICT(tenant_id, modulo, topico) "
            "DO UPDATE SET ultimo_id=excluded.ultimo_id, atualizado_em=excluded.atualizado_em",
            (ctx.tenant_id, modulo, topico, valor, agora()),
        )

    def _para_dlq(self, linha, motivo):
        self.banco.executar(
            "INSERT INTO dlq (tenant_id, outbox_id, topico, payload, motivo, tentativas, criado_em) "
            "VALUES (?,?,?,?,?,?,?)",
            (linha["tenant_id"], linha["id"], linha["topico"], linha["payload"], motivo,
             linha["tentativas"] + 1, agora()),
        )

    def contar_pendentes(self, ctx, topico=None):
        if topico:
            return self.banco.um(
                "SELECT COUNT(*) AS qtd FROM outbox WHERE tenant_id=? AND topico=? AND status='pendente'",
                (ctx.tenant_id, topico),
            )["qtd"]
        return self.banco.um(
            "SELECT COUNT(*) AS qtd FROM outbox WHERE tenant_id=? AND status='pendente'",
            (ctx.tenant_id,),
        )["qtd"]

    def drenar(self, ctx, modulo, handler, topico, limite=200):
        cursor = self._cursor(ctx, modulo, topico)
        linhas = self.banco.consultar(
            "SELECT * FROM outbox WHERE tenant_id=? AND topico=? AND status='pendente' AND id>? "
            "ORDER BY id ASC LIMIT ?",
            (ctx.tenant_id, topico, cursor, limite),
        )
        entregues, falhas = 0, 0
        for linha in linhas:
            payload = json.loads(linha["payload"])
            try:
                self.validador.validar(ctx, linha["esquema"], payload, linha["esquema_versao"],
                                       origem=f"entrega:{modulo}")
                handler(ctx, linha["topico"], payload, linha)
            except EsquemaInvalido as exc:
                self.banco.executar(
                    "UPDATE outbox SET status='dlq', tentativas=tentativas+1 WHERE id=?",
                    (linha["id"],),
                )
                self._para_dlq(linha, f"contrato invalido na borda: {exc.mensagem}")
                self._definir_cursor(ctx, modulo, topico, linha["id"])
                self.auditoria.registrar(ctx.tenant_id, ctx.ator, "evento.quarentena", topico,
                                         resultado="negado",
                                         detalhe={"outbox_id": linha["id"], "motivo": exc.mensagem})
                falhas += 1
                continue
            except Exception as exc:  # falha do consumidor: retenta e depois DLQ
                self.banco.executar(
                    "UPDATE outbox SET tentativas = tentativas + 1 WHERE id=?",
                    (linha["id"],),
                )
                tentativas = self.banco.um("SELECT tentativas FROM outbox WHERE id=?",
                                           (linha["id"],))["tentativas"]
                if tentativas >= self.tentativas_max:
                    self.banco.executar("UPDATE outbox SET status='dlq' WHERE id=?", (linha["id"],))
                    linha["tentativas"] = tentativas - 1
                    self._para_dlq(linha, f"falha no consumidor: {exc}")
                    self._definir_cursor(ctx, modulo, topico, linha["id"])
                    self.auditoria.registrar(ctx.tenant_id, ctx.ator, "evento.dead_letter", topico,
                                             resultado="erro",
                                             detalhe={"outbox_id": linha["id"], "motivo": str(exc)})
                    falhas += 1
                    continue
                self.auditoria.registrar(ctx.tenant_id, ctx.ator, "evento.falha_transitoria",
                                         topico, resultado="erro",
                                         detalhe={"outbox_id": linha["id"], "tentativas": tentativas})
                falhas += 1
                break  # preserva a ordem do topico ate o proximo ciclo
            else:
                self.banco.executar("UPDATE outbox SET status='entregue' WHERE id=?",
                                    (linha["id"],))
                self._definir_cursor(ctx, modulo, topico, linha["id"])
                self.auditoria.registrar(ctx.tenant_id, ctx.ator, "evento.entregue", topico,
                                         detalhe={"outbox_id": linha["id"], "modulo": modulo})
                entregues += 1
        return {"entregues": entregues, "falhas": falhas, "topico": topico}

    def replay(self, ctx, modulo, topico, handler, desde_id=0, ate_id=None, tenant_alvo=None):
        if tenant_alvo is not None and tenant_alvo != ctx.tenant_id:
            self.portao.violacao(ctx, "evento.replay_cross_tenant",
                                 f"replay solicitado para o tenant {tenant_alvo}", alvo=topico)
        ate = int(ate_id) if ate_id is not None else 10 ** 12
        linhas = self.banco.consultar(
            "SELECT * FROM outbox WHERE tenant_id=? AND topico=? AND id BETWEEN ? AND ? ORDER BY id ASC",
            (ctx.tenant_id, topico, int(desde_id), ate),
        )
        reentregues = 0
        for linha in linhas:
            payload = json.loads(linha["payload"])
            try:
                handler(ctx, linha["topico"], payload, linha)
            except Exception as exc:
                self.auditoria.registrar(ctx.tenant_id, ctx.ator, "evento.replay_falha", topico,
                                         resultado="erro",
                                         detalhe={"outbox_id": linha["id"], "motivo": str(exc)})
                continue
            reentregues += 1
        self.auditoria.registrar(ctx.tenant_id, ctx.ator, "evento.replay", topico,
                                 detalhe={"modulo": modulo, "total": len(linhas),
                                          "reentregues": reentregues, "ate_id": ate_id})
        return reentregues

    def listar_dlq(self, ctx, limite=100):
        return self.banco.consultar(
            "SELECT id, outbox_id, topico, motivo, tentativas, criado_em FROM dlq "
            "WHERE tenant_id=? ORDER BY id DESC LIMIT ?",
            (ctx.tenant_id, limite),
        )

    def saude(self, ctx):
        pendentes = self.banco.consultar(
            "SELECT topico, COUNT(*) AS qtd, MIN(criado_em) AS mais_antigo FROM outbox "
            "WHERE tenant_id=? AND status='pendente' GROUP BY topico ORDER BY topico",
            (ctx.tenant_id,),
        )
        referencia = agora_dt()
        fila = []
        for linha in pendentes:
            dt = para_dt(linha["mais_antigo"])
            atraso = int((referencia - dt).total_seconds()) if dt else 0
            fila.append({"topico": linha["topico"], "pendentes": linha["qtd"],
                         "mais_antigo": linha["mais_antigo"], "atraso_segundos": atraso})
        return {
            "pendentes": sum(item["pendentes"] for item in fila),
            "fila_por_topico": fila,
            "entregues": self.banco.um(
                "SELECT COUNT(*) AS qtd FROM outbox WHERE tenant_id=? AND status='entregue'",
                (ctx.tenant_id,))["qtd"],
            "dead_letters": self.banco.um(
                "SELECT COUNT(*) AS qtd FROM dlq WHERE tenant_id=?", (ctx.tenant_id,))["qtd"],
            "quarentena": self.banco.um(
                "SELECT COUNT(*) AS qtd FROM quarentena WHERE tenant_id=?", (ctx.tenant_id,))["qtd"],
        }