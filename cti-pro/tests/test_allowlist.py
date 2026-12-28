import unittest

from ori_cti_pro.allowlist import AllowlistServico
from ori_cti_pro.indicators import IndicadorServico
from tests.fakes import ambiente


class TestAllowlist(unittest.TestCase):
    def setUp(self):
        self.amb = ambiente()
        self.allow = AllowlistServico(self.amb.sessao)
        self.svc = IndicadorServico(self.amb.sessao)

    def test_dominio_pai_suprime_subdominio_com_registro(self):
        self.allow.adicionar(tipo="dominio", valor="permitido.com", motivo="domínio interno")
        r = self.svc.registrar(tipo="dominio", valor="sub.permitido.com",
                               source_id=self.amb.fonte["id"])
        self.assertEqual(r["acao"], "suprimido")
        self.assertEqual(self.svc.obter(r["indicador_id"])["estado"], "revogado")
        sup = self.allow.supressoes()
        self.assertEqual(len(sup), 1)
        self.assertEqual(sup[0]["valor_norm"], "sub.permitido.com")

    def test_cidr_da_allowlist_suprime_ip(self):
        self.allow.adicionar(tipo="ip", valor="10.0.0.0/8", motivo="rede interna")
        r = self.svc.registrar(tipo="ip", valor="10.1.2.3", source_id=self.amb.fonte["id"])
        self.assertEqual(r["acao"], "suprimido")
        self.assertEqual(len(self.allow.supressoes()), 1)

    def test_remover_allowlist_deixa_de_suprimir(self):
        regra = self.allow.adicionar(tipo="dominio", valor="permitido.com", motivo="temp")
        self.allow.remover(regra["id"])
        r = self.svc.registrar(tipo="dominio", valor="permitido.com",
                               source_id=self.amb.fonte["id"])
        self.assertEqual(r["acao"], "criado")
        self.assertEqual(self.allow.supressoes(), [])


if __name__ == "__main__":
    unittest.main()