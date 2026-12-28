import unittest

from testes.base import CasoBase, TENANT_B
from ori_sync.exemplos import achado, indicador


class TestSincronia(CasoBase):
    def test_vetor_de_versao_e_trilha_de_conflito(self):
        payload = achado("ach-a1")
        primeiro = self.ori.escrever(self.ctx_a, "vuln_scanner", "achado", "ach-a1", payload)
        self.assertEqual(primeiro["vetor"], {"vuln_scanner": 1})
        self.assertEqual(primeiro["versao"], 1)
        segundo = self.ori.escrever(self.ctx_a, "grc", "achado", "ach-a1", payload)
        self.assertEqual(segundo["vetor"], {"vuln_scanner": 1, "grc": 1})
        self.assertEqual(segundo["versao"], 2)
        self.assertEqual(self.ori.painel_saude(self.ctx_a)["conflitos"], 1)
        self.assertTrue(self.houve("sync.conflito", resultado="ok"))

    def test_ultima_escrita_valida_vence_e_antiga_e_descartada(self):
        self.ori.escrever(self.ctx_a, "vuln_scanner", "achado", "ach-a2",
                          achado("ach-a2", titulo="versao nova"), relogio=900)
        descartada = self.ori.escrever(self.ctx_a, "grc", "achado", "ach-a2",
                                       achado("ach-a2", titulo="versao antiga"), relogio=5)
        self.assertEqual(descartada["payload"]["titulo"], "versao nova")
        self.assertTrue(self.houve("sync.escrita_descartada"))
        repetida = self.ori.escrever(self.ctx_a, "grc", "achado", "ach-a2",
                                     achado("ach-a2", titulo="versao antiga"), relogio=5)
        self.assertEqual(repetida["payload"]["titulo"], "versao nova")
        conflitos = self.ori.banco.consultar(
            "SELECT vencedor_modulo, perdedor_modulo FROM conflitos WHERE objeto_id=?", ("ach-a2",))
        self.assertTrue(conflitos)
        self.assertEqual(conflitos[0]["vencedor_modulo"], "vuln_scanner")

    def test_escrita_mais_nova_vence(self):
        self.ori.escrever(self.ctx_a, "vuln_scanner", "achado", "ach-a3",
                          achado("ach-a3", titulo="v1"), relogio=10)
        self.ori.escrever(self.ctx_a, "grc", "achado", "ach-a3",
                          achado("ach-a3", titulo="v2"), relogio=11)
        atual = self.ori.ler(self.ctx_a, "achado", "ach-a3")
        self.assertEqual(atual["payload"]["titulo"], "v2")
        self.assertEqual(atual["modulo_origem"], "grc")

    def test_cursor_de_sincronia_incremental(self):
        self.ori.consumir(self.ctx_a, "rca", "indicador")
        self.ori.escrever(self.ctx_a, "cti", "indicador", "ioc-c1", indicador("ioc-c1"))
        lote1 = self.ori.consumir(self.ctx_a, "rca", "indicador")
        self.assertEqual([item["objeto_id"] for item in lote1], ["ioc-c1"])
        self.assertEqual(self.ori.consumir(self.ctx_a, "rca", "indicador"), [])
        self.ori.escrever(self.ctx_a, "cti", "indicador", "ioc-c2", indicador("ioc-c2"))
        lote2 = self.ori.consumir(self.ctx_a, "rca", "indicador")
        self.assertEqual([item["objeto_id"] for item in lote2], ["ioc-c2"])

    def test_cursor_isolado_entre_tenants(self):
        self.ori.consumir(self.ctx_a, "rca", "indicador")
        self.ori.consumir(self.ctx_b, "rca", "indicador")
        self.ori.escrever(self.ctx_b, "cti", "indicador", "ioc-b-novo",
                          indicador("ioc-b-novo", tenant=TENANT_B))
        self.assertEqual(self.ori.consumir(self.ctx_a, "rca", "indicador"), [])
        lote_b = self.ori.consumir(self.ctx_b, "rca", "indicador")
        self.assertEqual([item["objeto_id"] for item in lote_b], ["ioc-b-novo"])
        self.assertEqual(self.ori.painel_saude(self.ctx_b)["registros"],
                         self.ori.banco.um(
                             "SELECT COUNT(*) AS qtd FROM registros WHERE tenant_id=?",
                             (TENANT_B,))["qtd"])

    def test_auditoria_encadeada_detecta_adulteracao(self):
        ok, seq = self.ori.verificar_auditoria()
        self.assertTrue(ok)
        self.assertIsNone(seq)
        ultimo = self.ori.banco.um("SELECT MAX(seq) AS s FROM auditoria")["s"]
        self.ori.banco.executar("UPDATE auditoria SET detalhe=? WHERE seq=?",
                                ('{"adulterado": true}', ultimo))
        ok2, seq2 = self.ori.verificar_auditoria()
        self.assertFalse(ok2)
        self.assertEqual(seq2, ultimo)


if __name__ == "__main__":
    unittest.main()