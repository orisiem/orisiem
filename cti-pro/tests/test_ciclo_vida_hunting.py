import unittest

from ori_cti_pro.actors import AtorServico
from ori_cti_pro.attack_matrix import TtpServico
from ori_cti_pro.correlate import CorrelacaoServico
from ori_cti_pro.hunting import CacaServico
from ori_cti_pro.indicators import IndicadorServico
from tests.fakes import ambiente


class TestCicloDeVidaEHunting(unittest.TestCase):
    def setUp(self):
        self.amb = ambiente()
        self.svc = IndicadorServico(self.amb.sessao)
        self.ator = AtorServico(self.amb.sessao).criar(nome="Grupo Vitrine")
        TtpServico(self.amb.sessao).registrar("T1071", ator_id=self.ator["id"])

    def test_ciclo_completo_estados_e_auditoria(self):
        r = self.svc.registrar(tipo="dominio", valor="c2-exemplo.net",
                               source_id=self.amb.fonte["id"], confianca=80)
        ind_id = r["indicador_id"]
        self.assertEqual(self.svc.obter(ind_id)["estado"], "ativo")
        self.svc.confirmar(ind_id, motivo="confirmação manual")
        ind = self.svc.marcar_falso_positivo(ind_id, "domínio de cliente legítimo")
        self.assertEqual(ind["estado"], "em_revisao")
        self.assertTrue(ind["falso_positivo"])
        ind = self.svc.revisar(ind_id, "revogar", "falso positivo confirmado")
        self.assertEqual(ind["estado"], "revogado")
        self.assertEqual(self.svc.revisar(ind_id, "reabrir", "novo indício")["estado"], "ativo")
        cadeia = self.amb.sessao.verificar_cadeia()
        self.assertTrue(cadeia["ok"])
        self.assertGreaterEqual(cadeia["total"], 6)

    def test_deteccao_de_adulteracao_na_cadeia(self):
        self.svc.registrar(tipo="ip", valor="198.51.100.7", source_id=self.amb.fonte["id"])
        # adultera diretamente o detalhe de um evento de auditoria
        self.amb.banco.x("UPDATE cti_audit SET detalhe='{\"adulterado\":true}' WHERE id=1")
        resultado = self.amb.sessao.verificar_cadeia()
        self.assertFalse(resultado["ok"])
        self.assertEqual(resultado["quebra_em"], 1)

    def test_falso_positivo_exige_justificativa(self):
        from ori_cti_pro.core import ValidacaoError
        r = self.svc.registrar(tipo="ip", valor="198.51.100.9", source_id=self.amb.fonte["id"])
        with self.assertRaises(ValidacaoError):
            self.svc.marcar_falso_positivo(r["indicador_id"], "   ")

    def test_caca_alimenta_confianca(self):
        ind = self.svc.registrar(tipo="dominio", valor="c2-exemplo.net",
                                 source_id=self.amb.fonte["id"], confianca=60)["indicador_id"]
        self.amb.sessao  # mantém sessão
        AtorServico(self.amb.sessao).vincular(ind, "ator", self.ator["id"], "indica")
        CorrelacaoServico(self.amb.sessao).ingerir_evento({
            "event_uid": "ev-h1", "dominio": "sub.c2-exemplo.net"})
        caca = CacaServico(self.amb.sessao).criar(nome="Caça C2", hipotese="C2 ativo",
                                                  technique_id="T1071",
                                                  filtros={"tipos": ["dominio"]})
        res = caca.executar(caca["id"])
        self.assertEqual(res["resultado"], "achado")
        self.assertEqual(res["indicadores_reforcados"], 1)
        self.assertEqual(self.svc.obter(ind)["confianca_base"], 65)
        # segunda caça sem eventos: sem achado penaliza
        self.amb.banco.x("DELETE FROM cti_event WHERE tenant_id=?", (self.amb.sessao.tenant_id,))
        res2 = caca.executar(caca["id"])
        self.assertEqual(res2["resultado"], "sem_achado")
        self.assertEqual(self.svc.obter(ind)["confianca_base"], 63)


if __name__ == "__main__":
    unittest.main()