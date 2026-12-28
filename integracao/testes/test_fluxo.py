import json
import unittest

from testes.base import CasoBase
from ori_sync.exemplos import executar_fluxo


class TestFluxoIntegrado(CasoBase):
    def test_fluxo_usa_dados_do_tenant_e_nao_vaza(self):
        resumo = executar_fluxo(self.ori, self.ctx_a)
        self.assertEqual(resumo["caso"]["id"], "caso-002")
        self.assertGreaterEqual(resumo["drenagem_grc"]["entregues"], 1)
        self.assertEqual(resumo["drenagem_soar"]["entregues"], 1)

        alerta = self.ori.ler(self.ctx_a, "alerta", "alt-001")
        self.assertGreater(alerta["payload"]["risco_entidade"], 0.0)
        self.assertTrue(alerta["payload"]["vinculos"])
        self.assertEqual(alerta["payload"]["enriquecido_por"], "risco_entidade")

        achado = self.ori.ler(self.ctx_a, "achado", "ach-002")
        self.assertEqual(achado["modulo_origem"], "grc")
        self.assertEqual(achado["payload"]["ativo_id"], "ativ-003")

        self.assertIsNotNone(self.ori.obter_entidade(self.ctx_a, "caso", "caso-002"))
        self.assertEqual(self.ori.buscar(self.ctx_b, "Caso:"), [])
        self.assertEqual(self.ori.painel_saude(self.ctx_a)["pendentes"], 0)
        self.assertEqual(self.ori.painel_saude(self.ctx_b)["pendentes"], 0)
        self.assertEqual(self.ori.painel_saude(self.ctx_b)["quarentena"], 0)
        self.assertNotIn("caso-002", json.dumps(self.ori.exportar(self.ctx_b)))
        ok, seq = self.ori.verificar_auditoria()
        self.assertTrue(ok)
        self.assertIsNone(seq)

    def test_encerramento_do_dia_grava_trilha_completa(self):
        antes = len(self.auditorias())
        executar_fluxo(self.ori, self.ctx_a)
        depois = self.auditorias()
        self.assertGreater(len(depois), antes)
        self.assertTrue(any(item["acao"] == "evento.entregue" for item in depois))
        self.assertTrue(any(item["acao"] == "sync.escrita" for item in depois))
        self.assertTrue(any(item["acao"] == "indice.enriquecimento" for item in depois))


if __name__ == "__main__":
    unittest.main()