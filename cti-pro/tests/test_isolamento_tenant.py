import unittest

from ori_cti_pro.core import NaoAutorizado, NaoEncontrado
from ori_cti_pro.indicators import IndicadorServico
from ori_cti_pro.sources import FonteServico
from tests.fakes import ambiente, nova_sessao


class TestIsolamentoPorTenant(unittest.TestCase):
    def setUp(self):
        self.a = ambiente(tenant="tenant-a")
        self.b = ambiente(tenant="tenant-b", confiabilidade="A")

    def test_mesmo_valor_nao_vaza_entre_tenants(self):
        svc_a = IndicadorServico(self.a.sessao)
        svc_b = IndicadorServico(self.b.sessao)
        r_a = svc_a.registrar(tipo="dominio", valor="c2-exemplo.net",
                              source_id=self.a.fonte["id"])
        r_b = svc_b.registrar(tipo="dominio", valor="c2-exemplo.net",
                              source_id=self.b.fonte["id"])
        self.assertEqual(svc_a.listar()["total"], 1)
        self.assertEqual(svc_b.listar()["total"], 1)
        with self.assertRaises(NaoEncontrado):
            svc_a.obter(r_b["indicador_id"])
        with self.assertRaises(NaoEncontrado):
            svc_b.obter(r_a["indicador_id"])
        # fontes não atravessam tenants
        with self.assertRaises(NaoEncontrado):
            FonteServico(self.a.sessao).obter(self.b.fonte["id"])

    def test_cadeias_de_auditoria_independentes(self):
        IndicadorServico(self.a.sessao).registrar(tipo="ip", valor="198.51.100.7",
                                                  source_id=self.a.fonte["id"])
        IndicadorServico(self.b.sessao).registrar(tipo="ip", valor="198.51.100.7",
                                                  source_id=self.b.fonte["id"])
        ca = self.a.sessao.verificar_cadeia()
        cb = self.b.sessao.verificar_cadeia()
        self.assertTrue(ca["ok"])
        self.assertTrue(cb["ok"])
        self.assertEqual(ca["total"], 2)  # fonte + indicador
        self.assertEqual(cb["total"], 2)

    def test_tenant_obrigatorio_e_rbac(self):
        from ori_cti_pro.core import Sessao, TenantObrigatorio
        with self.assertRaises(TenantObrigatorio):
            Sessao(self.a.banco, "", "u", "admin_tenant")
        leitor = nova_sessao(self.a, "leitor_cti")
        with self.assertRaises(NaoAutorizado):
            IndicadorServico(leitor).registrar(tipo="ip", valor="198.51.100.8",
                                               source_id=self.a.fonte["id"])
        coletor = nova_sessao(self.a, "coletor")
        with self.assertRaises(NaoAutorizado):
            FonteServico(coletor).criar(nome="nova", tipo="feed", confiabilidade="C")


if __name__ == "__main__":
    unittest.main()