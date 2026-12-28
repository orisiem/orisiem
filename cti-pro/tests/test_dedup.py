import unittest

from ori_cti_pro.indicators import IndicadorServico
from tests.fakes import ambiente


class TestDeduplicacao(unittest.TestCase):
    def setUp(self):
        self.amb = ambiente()
        self.svc = IndicadorServico(self.amb.sessao)

    def test_mesmo_valor_mesma_fonte_deduplica_e_reforca(self):
        r1 = self.svc.registrar(tipo="dominio", valor="Banco-Exemplo.COM",
                                source_id=self.amb.fonte["id"], confianca=80)
        r2 = self.svc.registrar(tipo="dominio", valor="banco-exemplo.com.",
                                source_id=self.amb.fonte["id"], confianca=80)
        self.assertEqual(r1["acao"], "criado")
        self.assertEqual(r2["acao"], "atualizado")
        self.assertEqual(r1["indicador_id"], r2["indicador_id"])
        self.assertEqual(self.svc.listar()["total"], 1)
        ind = self.svc.obter(r1["indicador_id"])
        self.assertEqual(ind["confirmacoes"], 1)
        self.assertEqual(ind["confianca_base"], 85)
        self.assertEqual(len(self.svc.proveniencia(r1["indicador_id"])), 2)

    def test_fontes_diferentes_mantem_linhas_separadas(self):
        from ori_cti_pro.sources import FonteServico
        outra = FonteServico(self.amb.sessao).criar(nome="fonte-b", tipo="api", confiabilidade="A")
        self.svc.registrar(tipo="ip", valor="198.51.100.7", source_id=self.amb.fonte["id"])
        self.svc.registrar(tipo="ip", valor="198.51.100.7", source_id=outra["id"])
        self.assertEqual(self.svc.listar({"tipo": "ip"})["total"], 2)

    def test_normalizacao_canonica(self):
        r = self.svc.registrar(tipo="ip", valor="203.0.113.9/24",
                               source_id=self.amb.fonte["id"])
        self.assertEqual(self.svc.obter(r["indicador_id"])["valor_norm"], "203.0.113.0/24")
        r2 = self.svc.registrar(tipo="cve", valor="cve-2026-0001",
                                source_id=self.amb.fonte["id"])
        self.assertEqual(self.svc.obter(r2["indicador_id"])["valor_norm"], "CVE-2026-0001")


if __name__ == "__main__":
    unittest.main()