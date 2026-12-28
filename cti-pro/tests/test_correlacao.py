import unittest

from ori_cti_pro.correlate import CorrelacaoServico
from ori_cti_pro.indicators import IndicadorServico
from tests.fakes import ambiente, nova_sessao


class TestCorrelacao(unittest.TestCase):
    def setUp(self):
        self.amb = ambiente()
        self.svc = IndicadorServico(self.amb.sessao)
        self.cor = CorrelacaoServico(self.amb.sessao)
        self.i_exato = self.svc.registrar(tipo="ip", valor="198.51.100.7",
                                          source_id=self.amb.fonte["id"], confianca=80)["indicador_id"]
        self.i_cidr = self.svc.registrar(tipo="ip", valor="203.0.113.0/24",
                                         source_id=self.amb.fonte["id"], confianca=80)["indicador_id"]
        self.i_dom = self.svc.registrar(tipo="dominio", valor="banco-exemplo.com",
                                        source_id=self.amb.fonte["id"], confianca=70)["indicador_id"]

    def test_correlacao_exata_cidr_e_dominio_pai(self):
        evt = self.cor.ingerir_evento({
            "event_uid": "ev-1", "src_ip": "203.0.113.55",
            "dominio": "login.banco-exemplo.com", "ativo_criticidade": 4})
        alertas = self.cor.correlacionar_evento(evt)
        motivos = sorted(a["motivo"] for a in alertas)
        self.assertEqual(motivos, ["cidr", "dominio_pai"])
        ids = {a["indicador_id"] for a in alertas}
        self.assertEqual(ids, {self.i_cidr, self.i_dom})
        # score = confiança * criticidade
        alerta_cidr = next(a for a in alertas if a["motivo"] == "cidr")
        self.assertEqual(alerta_cidr["severidade"], "alta")
        self.assertEqual(alerta_cidr["score"], 64.0)

    def test_dominio_pai_nao_casa_sufixo_falso(self):
        evt = self.cor.ingerir_evento({"event_uid": "ev-2",
                                       "dominio": "naobanco-exemplo.com"})
        self.assertEqual(self.cor.correlacionar_evento(evt), [])

    def test_match_exato_ip_e_deduplicacao_de_alerta(self):
        evt = self.cor.ingerir_evento({"event_uid": "ev-3", "src_ip": "198.51.100.7"})
        a1 = self.cor.correlacionar_evento(evt)
        a2 = self.cor.correlacionar_evento(evt)
        self.assertEqual(len(a1), 1)
        self.assertEqual(a2, [])
        self.assertEqual(a1[0]["indicador_id"], self.i_exato)

    def test_fila_revisao_e_triagem(self):
        evt = self.cor.ingerir_evento({"event_uid": "ev-4", "src_ip": "198.51.100.7",
                                       "ativo_criticidade": 5})
        alertas = self.cor.correlacionar_evento(evt)
        fila = self.cor.fila_revisao()
        self.assertEqual(len(fila["alertas"]), 1)
        self.cor.triar_alerta(alertas[0]["id"], "aceitar", "confirmado")
        self.assertEqual(self.cor.fila_revisao()["alertas"], [])
        # analista_soc não pode criar indicadores, mas pode triar
        soc = nova_sessao(self.amb, "analista_soc")
        fila_soc = CorrelacaoServico(soc).fila_revisao()
        self.assertEqual(fila_soc["alertas"], [])


if __name__ == "__main__":
    unittest.main()