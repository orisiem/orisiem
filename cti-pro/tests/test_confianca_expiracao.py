import unittest

from ori_cti_pro.indicators import IndicadorServico
from tests.fakes import ambiente


class TestDecaimentoEExpiracao(unittest.TestCase):
    def setUp(self):
        self.amb = ambiente()  # confiabilidade B => base 80
        self.svc = IndicadorServico(self.amb.sessao)

    def test_decaimento_por_meia_vida(self):
        r = self.svc.registrar(tipo="ip", valor="198.51.100.7", source_id=self.amb.fonte["id"])
        self.assertEqual(self.svc.obter(r["indicador_id"])["confianca_efetiva"], 80)
        self.amb.relogio.avancar(dias=14)
        self.assertEqual(self.svc.obter(r["indicador_id"])["confianca_efetiva"], 40)
        self.amb.relogio.avancar(dias=14)
        self.assertEqual(self.svc.obter(r["indicador_id"])["confianca_efetiva"], 20)

    def test_reforco_por_confirmacao_respeita_teto(self):
        r = self.svc.registrar(tipo="dominio", valor="c2-exemplo.net",
                               source_id=self.amb.fonte["id"])
        for _ in range(10):
            self.svc.confirmar(r["indicador_id"], motivo="teste")
        ind = self.svc.obter(r["indicador_id"])
        self.assertEqual(ind["confianca_base"], 100)
        self.assertEqual(ind["confirmacoes"], 10)

    def test_expiracao_automatica_e_reativacao(self):
        r = self.svc.registrar(tipo="ip", valor="203.0.113.10", source_id=self.amb.fonte["id"])
        self.assertEqual(self.svc.obter(r["indicador_id"])["estado"], "ativo")
        self.amb.relogio.avancar(dias=29)
        self.assertEqual(self.svc.sweep_expiracao(), 0)
        self.amb.relogio.avancar(dias=2)
        self.assertEqual(self.svc.sweep_expiracao(), 1)
        self.assertEqual(self.svc.obter(r["indicador_id"])["estado"], "expirado")
        # reconfirmação reativa
        self.svc.registrar(tipo="ip", valor="203.0.113.10", source_id=self.amb.fonte["id"])
        self.assertEqual(self.svc.obter(r["indicador_id"])["estado"], "ativo")

    def test_penalidade_reduz_confianca(self):
        r = self.svc.registrar(tipo="url", valor="https://c2-exemplo.net/painel",
                               source_id=self.amb.fonte["id"])
        ind = self.svc.penalizar(r["indicador_id"], 10, motivo="teste")
        self.assertEqual(ind["confianca_base"], 70)


if __name__ == "__main__":
    unittest.main()