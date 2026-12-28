import unittest

from ori_cti_pro.collect import Coletor
from ori_cti_pro.distribution import DistribuicaoServico
from ori_cti_pro.integrations import (consulta_oriql, cve_para_indicador, despachar_webhooks,
                                      executar_consulta, indicadores_para_regras,
                                      ioc_de_caso_dfir, para_feeds, criar_webhook)
from ori_cti_pro.reports import relatorio_executivo, relatorio_tecnico, render_html
from ori_cti_pro.screens import montar_tela_cti
from ori_cti_pro.sharing import CompartilhamentoServico
from tests.fakes import TransporteFalso, ambiente


class TestColetaEIntegracoes(unittest.TestCase):
    def setUp(self):
        self.amb = ambiente()
        self.transporte = TransporteFalso()
        self.coletor = Coletor(self.amb.sessao, self.transporte)

    def test_coleta_com_etag_e_304(self):
        url = self.amb.fonte["url_hint"]
        self.transporte.registrar(url, [
            {"tipo": "ip", "valor": "198.51.100.7", "referencia": "r1", "confianca": 70},
            {"tipo": "dominio", "valor": "c2-exemplo.net", "referencia": "r2"},
            {"valor": "CVE-2026-0001", "referencia": "r3"}  # tipo inferido
        ], etag="etag-1")
        r1 = self.coletor.executar(self.amb.fonte["id"])
        self.assertEqual(r1["status"], "ok")
        self.assertEqual(r1["novos"], 3)
        r2 = self.coletor.executar(self.amb.fonte["id"])
        self.assertEqual(r2["status"], "sem_alteracao")
        self.assertEqual(self.transporte.chamadas[-1]["etag"], "etag-1")

    def test_coleta_respeita_teto_de_disco(self):
        from ori_cti_pro.sources import FonteServico
        fonte = FonteServico(self.amb.sessao).criar(nome="fonte-mini", tipo="feed",
                                                    confiabilidade="C", teto_disco_mb=1,
                                                    url_hint="https://exemplo.invalid/grande.json")
        self.transporte.registrar(fonte["url_hint"], [{"tipo": "ip", "valor": "198.51.100.9"}]
                                  * 1 + [{"padding": "x" * 2_000_000}], etag="e1")
        r = self.coletor.executar(fonte["id"])
        self.assertEqual(r["status"], "limite_disco")

    def test_coleta_sem_transporte_registra_falha(self):
        r = Coletor(self.amb.sessao).executar(self.amb.fonte["id"])
        self.assertEqual(r["status"], "sem_transporte")

    def test_contratos_de_integracao(self):
        from ori_cti_pro.indicators import IndicadorServico
        svc = IndicadorServico(self.amb.sessao)
        ind = svc.registrar(tipo="dominio", valor="c2-exemplo.net",
                            source_id=self.amb.fonte["id"], confianca=90, tlp="RED")
        # Feeds
        self.assertEqual(len(para_feeds(self.amb.sessao)), 1)
        # Regras: desabilitadas por padrão e com metadados obrigatórios
        regras = indicadores_para_regras(self.amb.sessao)
        self.assertEqual(len(regras), 1)
        self.assertEqual(regras[0]["status"], "desabilitado")
        for campo in ("nome", "descricao", "severidade", "fonte", "licenca"):
            self.assertIn(campo, regras[0])
        # ORIQL / Discover
        consulta = consulta_oriql({"tipo": "dominio", "min_confianca": 50})
        self.assertIn("cti.indicador", consulta)
        self.assertEqual(executar_consulta(self.amb.sessao, {"tipo": "dominio"})["total"], 1)
        # Vuln Scanner
        cve = cve_para_indicador(self.amb.sessao, "CVE-2026-0002")
        self.assertEqual(cve["acao"], "criado")
        # DFIR
        ioc = ioc_de_caso_dfir(self.amb.sessao, "caso-001", "ip", "203.0.113.77")
        self.assertEqual(ioc["acao"], "criado")
        # n8n / webhooks com transporte falso
        criar_webhook(self.amb.sessao, "n8n-critico", "https://fluxo.invalid/webhook",
                      limiar_confianca=85)
        despachos = despachar_webhooks(self.amb.sessao, self.transporte)
        self.assertEqual(len(despachos), 1)
        self.assertEqual(despachos[0]["status"], "entregue")
        self.assertEqual(self.transporte.posts[0]["payload"]["evento"], "indicador.critico")
        self.assertEqual(despachar_webhooks(self.amb.sessao, self.transporte), [])

    def test_distribuicao_interna_por_colecao_e_tlp(self):
        from ori_cti_pro.indicators import IndicadorServico
        svc = IndicadorServico(self.amb.sessao)
        svc.registrar(tipo="dominio", valor="c2-exemplo.net", source_id=self.amb.fonte["id"],
                      confianca=80, tlp="RED")
        svc.registrar(tipo="dominio", valor="banco-exemplo.com", source_id=self.amb.fonte["id"],
                      confianca=60, tlp="GREEN")
        sh = CompartilhamentoServico(self.amb.sessao)
        b = sh.exportar("pacote-ambar", tlp_max="AMBER")["bundle_id"]
        dist = DistribuicaoServico(self.amb.sessao)
        col = dist.criar_colecao(nome="colecao-analistas", classificacao_tlp="AMBER")
        dist.publicar(col["id"], b)
        consulta = dist.consultar(col["id"], tlp_solicitante="GREEN")
        tlps = {o["x_ori"]["tlp"] for o in consulta["objects"] if o["type"] == "indicator"}
        self.assertEqual(tlps, {"GREEN"})

    def test_relatorios_e_tela(self):
        from ori_cti_pro.indicators import IndicadorServico
        IndicadorServico(self.amb.sessao).registrar(
            tipo="ip", valor="198.51.100.7", source_id=self.amb.fonte["id"], confianca=80)
        tec = relatorio_tecnico(self.amb.sessao)
        self.assertIn("cobertura_attack", tec)
        exe = relatorio_executivo(self.amb.sessao)
        self.assertEqual(exe["tipo"], "executivo")
        html = render_html(tec, "AMBER")
        self.assertIn("TLP:AMBER", html)
        self.assertIn("<table>", html)
        tela = montar_tela_cti(self.amb.sessao)
        self.assertEqual(tela["esquema"]["tela"], "cti")
        self.assertEqual(tela["dados"]["resumo"]["total_indicadores"], 1)


if __name__ == "__main__":
    unittest.main()