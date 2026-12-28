import unittest

from ori_cti_pro.core import TlpNegado
from ori_cti_pro.indicators import IndicadorServico
from ori_cti_pro.sharing import CompartilhamentoServico
from ori_cti_pro.sources import FonteServico
from tests.fakes import ambiente, nova_sessao


class TestTlpECompartilhamento(unittest.TestCase):
    def setUp(self):
        self.amb = ambiente()
        self.svc = IndicadorServico(self.amb.sessao)
        self.ids = {}
        for tlp in ("WHITE", "GREEN", "AMBER", "RED"):
            valor = f"{tlp.lower()}-exemplo.net"
            r = self.svc.registrar(tipo="dominio", valor=valor,
                                   source_id=self.amb.fonte["id"], confianca=60, tlp=tlp)
            self.ids[tlp] = r["indicador_id"]

    def test_exportacao_respeita_teto_tlp(self):
        sh = CompartilhamentoServico(self.amb.sessao)
        res = sh.exportar("pacote-green", tlp_max="GREEN")
        indicadores = [o for o in res["bundle"]["objects"] if o["type"] == "indicator"]
        self.assertEqual(len(indicadores), 2)
        self.assertEqual(res["excluidos_por_tlp"], 2)
        tlps = {o["x_ori"]["tlp"] for o in indicadores}
        self.assertEqual(tlps, {"WHITE", "GREEN"})

    def test_papel_sem_permissao_restrita_nao_exporta_vermelho(self):
        analista = nova_sessao(self.amb, "analista_cti")
        sh = CompartilhamentoServico(analista)
        with self.assertRaises(TlpNegado):
            sh.exportar("tentativa", tlp_max="RED")
        res = sh.exportar("ok", tlp_max="AMBER")
        indicadores = [o for o in res["bundle"]["objects"] if o["type"] == "indicator"]
        self.assertEqual(len(indicadores), 3)

    def test_importacao_em_outro_tenant(self):
        sh = CompartilhamentoServico(self.amb.sessao)
        bundle = sh.exportar("pacote", tlp_max="GREEN")["bundle"]

        outro = ambiente(tenant="tenant-b")
        # fonte no tenant de destino
        fonte_destino = FonteServico(outro.sessao).criar(nome="importacao", tipo="api",
                                                         confiabilidade="B")
        res = CompartilhamentoServico(outro.sessao).importar(bundle, fonte_destino["id"])
        self.assertEqual(res["indicadores_novos"], 2)
        self.assertEqual(IndicadorServico(outro.sessao).listar()["total"], 2)


if __name__ == "__main__":
    unittest.main()