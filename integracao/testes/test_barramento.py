import unittest

from testes.base import CasoBase
from ori_sync.exemplos import indicador


class TestBarramento(CasoBase):
    def publicar_ioc(self, sufixo, ctx=None):
        ctx = ctx or self.ctx_a
        payload = indicador(f"ioc-{sufixo}", tenant=ctx.tenant_id)
        self.ori.publicar(ctx, "cti.indicador_novo", payload,
                          f"cti.{ctx.tenant_id}.{sufixo}", "indicador", "cti")
        return payload

    def test_entrega_ordenada_e_cursor_incremental(self):
        vistos = []

        def consumidor(ctx, topico, payload, linha):
            vistos.append(payload["id"])

        for indice in range(3):
            self.publicar_ioc(f"ord-{indice}")
        primeiro = self.ori.drenar(self.ctx_a, "cti_pro", handler=consumidor,
                                   topico="cti.indicador_novo")
        self.assertEqual(primeiro["entregues"], 3)
        self.assertEqual(vistos, ["ioc-ord-0", "ioc-ord-1", "ioc-ord-2"])
        segundo = self.ori.drenar(self.ctx_a, "cti_pro", handler=consumidor,
                                  topico="cti.indicador_novo")
        self.assertEqual(segundo["entregues"], 0)
        self.publicar_ioc("ord-3")
        terceiro = self.ori.drenar(self.ctx_a, "cti_pro", handler=consumidor,
                                   topico="cti.indicador_novo")
        self.assertEqual(terceiro["entregues"], 1)
        self.assertEqual(vistos[-1], "ioc-ord-3")

    def test_filas_isoladas_por_tenant(self):
        self.publicar_ioc("fila-a")
        self.assertEqual(self.ori.barramento.contar_pendentes(self.ctx_a, "cti.indicador_novo"), 1)
        self.assertEqual(self.ori.barramento.contar_pendentes(self.ctx_b, "cti.indicador_novo"), 0)
        resultado = self.ori.drenar(self.ctx_b, "cti_pro", topico="cti.indicador_novo")
        self.assertEqual(resultado["entregues"], 0)
        self.assertEqual(self.ori.barramento.contar_pendentes(self.ctx_a, "cti.indicador_novo"), 1)

    def test_outbox_transacional_reverte_com_a_transacao(self):
        antes = self.ori.barramento.contar_pendentes(self.ctx_a, "cti.indicador_novo")
        payload = indicador("ioc-tx")
        with self.assertRaises(RuntimeError):
            with self.ori.banco.transacao():
                self.ori.escrever(self.ctx_a, "cti", "indicador", "ioc-tx", payload)
                self.ori.publicar(self.ctx_a, "cti.indicador_novo", payload, "cti.tx.1",
                                  "indicador", "cti")
                raise RuntimeError("falha simulada do modulo")
        self.assertEqual(self.ori.barramento.contar_pendentes(self.ctx_a, "cti.indicador_novo"),
                         antes)
        self.assertIsNone(self.ori.ler(self.ctx_a, "indicador", "ioc-tx"))
        _, novo = self.ori.publicar(self.ctx_a, "cti.indicador_novo", payload, "cti.tx.1",
                                    "indicador", "cti")
        self.assertTrue(novo)

    def test_idempotencia_por_chave_de_dedup(self):
        payload = indicador("ioc-idem")
        id1, novo1 = self.ori.publicar(self.ctx_a, "cti.indicador_novo", payload, "chave-idem",
                                       "indicador", "cti")
        id2, novo2 = self.ori.publicar(self.ctx_a, "cti.indicador_novo", payload, "chave-idem",
                                       "indicador", "cti")
        self.assertTrue(novo1)
        self.assertIsNotNone(id1)
        self.assertFalse(novo2)
        self.assertIsNone(id2)
        self.assertEqual(self.ori.barramento.contar_pendentes(self.ctx_a, "cti.indicador_novo"), 1)
        self.assertTrue(self.houve("evento.duplicado", resultado="ok"))
        payload_b = indicador("ioc-idem", tenant=self.ctx_b.tenant_id)
        _, novo_b = self.ori.publicar(self.ctx_b, "cti.indicador_novo", payload_b, "chave-idem",
                                      "indicador", "cti")
        self.assertTrue(novo_b)

    def test_dead_letter_apos_falhas_e_retomada(self):
        def quebrado(ctx, topico, payload, linha):
            raise ValueError("consumidor quebrado")

        self.publicar_ioc("dlq-1")
        for _ in range(3):
            self.ori.drenar(self.ctx_a, "cti_pro", handler=quebrado, topico="cti.indicador_novo")
        dlq = self.ori.listar_dlq(self.ctx_a)
        self.assertEqual(len(dlq), 1)
        self.assertIn("consumidor quebrado", dlq[0]["motivo"])
        self.assertEqual(self.ori.barramento.contar_pendentes(self.ctx_a, "cti.indicador_novo"), 0)
        self.assertTrue(self.houve("evento.dead_letter", resultado="erro"))
        vistos = []

        def bom(ctx, topico, payload, linha):
            vistos.append(payload["id"])

        self.publicar_ioc("dlq-2")
        resultado = self.ori.drenar(self.ctx_a, "cti_pro", handler=bom,
                                    topico="cti.indicador_novo")
        self.assertEqual(resultado["entregues"], 1)
        self.assertEqual(vistos, ["ioc-dlq-2"])

    def test_degradacao_graciosa_modulo_fora_do_ar(self):
        vistos = []

        def consumidor(ctx, topico, payload, linha):
            vistos.append(payload["id"])

        self.publicar_ioc("off-1")
        self.ori.modulos_ausentar("cti_pro")
        retido = self.ori.drenar(self.ctx_a, "cti_pro", handler=consumidor,
                                 topico="cti.indicador_novo")
        self.assertEqual(retido["entregues"], 0)
        self.assertEqual(retido["motivo"], "modulo_indisponivel")
        self.assertGreaterEqual(retido["retidos"], 1)
        self.assertEqual(vistos, [])
        self.assertEqual(self.ori.barramento.contar_pendentes(self.ctx_a, "cti.indicador_novo"), 1)
        self.ori.modulos_restaurar("cti_pro")
        entregue = self.ori.drenar(self.ctx_a, "cti_pro", handler=consumidor,
                                   topico="cti.indicador_novo")
        self.assertEqual(entregue["entregues"], 1)
        self.assertEqual(vistos, ["ioc-off-1"])

    def test_replay_controlado(self):
        vistos = []

        def consumidor(ctx, topico, payload, linha):
            vistos.append(payload["id"])

        self.publicar_ioc("rep-1")
        self.publicar_ioc("rep-2")
        self.ori.drenar(self.ctx_a, "cti_pro", handler=consumidor, topico="cti.indicador_novo")
        self.assertEqual(len(vistos), 2)
        vistos.clear()
        reentregues = self.ori.replay(self.ctx_a, "cti_pro", "cti.indicador_novo", consumidor)
        self.assertEqual(reentregues, 2)
        self.assertEqual(len(vistos), 2)
        self.assertTrue(self.houve("evento.replay", resultado="ok"))
        self.assertEqual(self.ori.replay(self.ctx_b, "cti_pro", "cti.indicador_novo", consumidor), 0)

    def test_painel_de_saude_por_tenant(self):
        self.publicar_ioc("painel-1")
        saude_a = self.ori.painel_saude(self.ctx_a)
        self.assertEqual(saude_a["tenant_id"], self.ctx_a.tenant_id)
        self.assertEqual(saude_a["pendentes"], 1)
        self.assertEqual(saude_a["fila_por_topico"][0]["topico"], "cti.indicador_novo")
        self.assertGreaterEqual(saude_a["fila_por_topico"][0]["atraso_segundos"], 0)
        self.assertIn("cti_pro", saude_a["modulos"])
        saude_b = self.ori.painel_saude(self.ctx_b)
        self.assertEqual(saude_b["pendentes"], 0)
        self.assertEqual(saude_b["dead_letters"], 0)


if __name__ == "__main__":
    unittest.main()