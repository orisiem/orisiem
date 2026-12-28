import unittest

from ori_cti_pro.actors import AtorServico
from ori_cti_pro.attack_matrix import TtpServico
from ori_cti_pro.coverage import CoberturaServico
from tests.fakes import ambiente


class TestCoberturaAttack(unittest.TestCase):
    def setUp(self):
        self.amb = ambiente()
        self.cov = CoberturaServico(self.amb.sessao)
        self.ator = AtorServico(self.amb.sessao).criar(nome="Grupo Corvo Cinza")
        self.ttp = TtpServico(self.amb.sessao)
        self.ttp.registrar("T1071", ator_id=self.ator["id"])
        self.ttp.registrar("T1190", ator_id=self.ator["id"])

    def test_tecnica_com_regra_fica_coberta(self):
        self.cov.registrar_regra("T1071", "regra-ori-001", "Conexão a destino suspeito")
        cobertura = {c["technique_id"]: c for c in self.cov.cobertura()}
        self.assertTrue(cobertura["T1071"]["coberto"])
        self.assertFalse(cobertura["T1190"]["coberto"])

    def test_lacunas_listam_tecnicas_sem_regra(self):
        self.cov.registrar_regra("T1071", "regra-ori-001", "Conexão a destino suspeito")
        lacunas = {l["technique_id"] for l in self.cov.lacunas()}
        self.assertEqual(lacunas, {"T1190"})

    def test_mapa_calor_cobre_todas_as_taticas(self):
        self.cov.registrar_regra("T1071", "regra-ori-001", "Conexão a destino suspeito")
        calor = self.cov.mapa_calor()
        self.assertEqual(len(calor), 14)
        t_map = {t["tactic_id"]: t for t in calor}
        self.assertEqual(t_map["TA0011"]["cobertas"], 1)
        self.assertEqual(t_map["TA0001"]["total_tecnicas"], 3)
        self.assertEqual(t_map["TA0001"]["cobertas"], 0)

    def test_tecnica_fora_do_catalogo_e_rejeitada(self):
        from ori_cti_pro.core import ValidacaoError
        with self.assertRaises(ValidacaoError):
            self.cov.registrar_regra("T9999", "regra-x", "inexistente")


if __name__ == "__main__":
    unittest.main()