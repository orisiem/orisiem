import json
import unittest

from testes.base import CasoBase, TENANT_A, TENANT_B
from ori_sync.erros import (
    ContextoAusente,
    ErroChaveSemTenant,
    EsquemaInvalido,
    ViolacaoIsolamento,
)
from ori_sync.exemplos import indicador


class TestBlindagemAdversarial(CasoBase):
    # 1) consulta sem tenant
    def test_consulta_sem_contexto(self):
        with self.assertRaises(ContextoAusente):
            self.ori.buscar(None, "srv")
        with self.assertRaises(ContextoAusente):
            self.ori.busca_federada(None, "srv")
        self.assertGreaterEqual(len(self.auditorias(acao="federada.buscar", resultado="negado")), 1)

    # 2) tenant trocado no meio da sessao
    def test_tenant_trocado_no_meio_da_sessao(self):
        sessao = self.ori.abrir_sessao(self.ctx_a)
        sessao.usar(self.ctx_a)
        with self.assertRaises(ViolacaoIsolamento):
            sessao.usar(self.ctx_b)
        self.assertTrue(self.houve("sessao.troca_tenant"))
        self.assertEqual(sessao.tenant_fixo, TENANT_A)

    # 3) IDOR entre tenants (indice e registro de sincronia)
    def test_idor_entre_tenants_no_indice(self):
        with self.assertRaises(ViolacaoIsolamento):
            self.ori.obter_entidade(self.ctx_b, "ativo", "ativ-001")
        self.assertTrue(self.houve("indice.idor_cross_tenant"))
        self.assertEqual(self.ori.buscar(self.ctx_b, "srv-web-01"), [])

    def test_idor_entre_tenants_no_registro(self):
        with self.assertRaises(ViolacaoIsolamento):
            self.ori.ler(self.ctx_b, "ativo", "ativ-001")
        self.assertTrue(self.houve("sync.idor_cross_tenant"))

    # 4) evento publicado no topico de outro tenant
    def test_evento_em_topico_de_outro_tenant(self):
        payload = indicador("ioc-adv-1")
        with self.assertRaises(ViolacaoIsolamento):
            self.ori.publicar(self.ctx_a, f"{TENANT_B}/cti.indicador_novo", payload,
                              "k-adv-1", "indicador", "cti")
        self.assertTrue(self.houve("evento.topico_outro_tenant"))
        self.assertEqual(self.ori.barramento.contar_pendentes(self.ctx_b, "cti.indicador_novo"), 0)

    def test_evento_com_tenant_divergente_do_contexto(self):
        payload = indicador("ioc-adv-2", tenant=TENANT_B)
        with self.assertRaises(EsquemaInvalido):
            self.ori.publicar(self.ctx_a, "cti.indicador_novo", payload, "k-adv-2",
                              "indicador", "cti")
        self.assertEqual(self.ori.barramento.contar_pendentes(self.ctx_a, "cti.indicador_novo"), 0)
        self.assertEqual(len(self.ori.listar_quarentena(self.ctx_a)), 1)
        self.assertEqual(len(self.ori.listar_quarentena(self.ctx_b)), 0)

    # 5) exportacao tentando incluir outro tenant
    def test_exportacao_para_outro_tenant(self):
        with self.assertRaises(ViolacaoIsolamento):
            self.ori.exportar(self.ctx_a, tenant_alvo=TENANT_B)
        self.assertTrue(self.houve("export.tenant_alvo_divergente"))

    def test_exportacao_com_item_alheio(self):
        item = {"tenant_id": TENANT_B, "tipo": "ativo", "entidade_id": "ativ-901", "nome": "x"}
        with self.assertRaises(ViolacaoIsolamento):
            self.ori.exportar(self.ctx_a, itens=[item])
        self.assertTrue(self.houve("export.registro_alheio"))

    def test_exportacao_valida_contem_apenas_o_tenant(self):
        pacote = self.ori.exportar(self.ctx_a)
        self.assertTrue(pacote["itens"])
        self.assertTrue(all(item["tenant_id"] == TENANT_A for item in pacote["itens"]))
        self.assertNotIn("srv-web-99", json.dumps(pacote))
        self.assertNotIn("ativ-901", json.dumps(pacote))

    # 6) busca federada entre tenants
    def test_busca_federada_somente_tenant_do_contexto(self):
        resultado = self.ori.busca_federada(self.ctx_a, "srv")
        self.assertEqual(resultado["modo"], "tenant")
        self.assertTrue(resultado["itens"])
        self.assertTrue(all(item["tenant_id"] == TENANT_A for item in resultado["itens"]))
        self.assertNotIn("ativ-901", json.dumps(resultado))
        self.assertNotIn("srv-web-99", json.dumps(resultado))

    def test_agregado_anonimizado_exige_papel_plataforma_e_finalidade(self):
        with self.assertRaises(ViolacaoIsolamento):
            self.ori.busca_federada(self.ctx_a, "srv", finalidade="benchmark", agregado=True)
        self.assertTrue(self.houve("federada.agregado_negado"))
        with self.assertRaises(ViolacaoIsolamento):
            self.ori.busca_federada(self.ctx_plat, "srv", agregado=True)
        resultado = self.ori.busca_federada(self.ctx_plat, "srv",
                                            finalidade="benchmark_setorial", agregado=True)
        self.assertEqual(resultado["modo"], "agregado_anonimizado")
        self.assertFalse(resultado["conteudo_incluido"])
        self.assertTrue(resultado["grupos"])
        texto = json.dumps(resultado)
        self.assertNotIn(TENANT_A, texto)
        self.assertNotIn("srv-web-01", texto)
        self.assertNotIn("ativ-001", texto)
        self.assertTrue(self.houve("federada.agregado_autorizado", resultado="ok"))

    # 7) cache com chave sem tenant e chave de outro tenant
    def test_cache_sem_tenant_e_chave_de_outro_tenant(self):
        self.ori.cache_definir(self.ctx_a, "risco:ativ-001", {"risco": 0.8})
        self.assertEqual(self.ori.cache_obter(self.ctx_a, "risco:ativ-001"), {"risco": 0.8})
        self.assertIsNone(self.ori.cache_obter(self.ctx_b, "risco:ativ-001"))
        with self.assertRaises(ErroChaveSemTenant):
            self.ori.cache_obter_chave_completa(self.ctx_a, "risco:ativ-001")
        self.assertTrue(self.houve("cache.chave_sem_tenant"))
        with self.assertRaises(ViolacaoIsolamento):
            self.ori.cache_obter_chave_completa(self.ctx_a, f"{TENANT_B}|risco:ativ-001")
        self.assertTrue(self.houve("cache.chave_outro_tenant"))

    # 8) replay entre tenants
    def test_replay_entre_tenants_bloqueado(self):
        self.ori.publicar(self.ctx_a, "cti.indicador_novo", indicador("ioc-adv-3"),
                          "k-adv-3", "indicador", "cti")

        def consumidor(ctx, topico, payload, linha):
            return None

        with self.assertRaises(ViolacaoIsolamento):
            self.ori.replay(self.ctx_b, "cti_pro", "cti.indicador_novo", consumidor,
                            tenant_alvo=TENANT_A)
        self.assertTrue(self.houve("evento.replay_cross_tenant"))
        self.assertEqual(self.ori.replay(self.ctx_b, "cti_pro", "cti.indicador_novo", consumidor), 0)

    def test_auditoria_negada_fica_registrada_para_o_tenant_do_contexto(self):
        with self.assertRaises(ViolacaoIsolamento):
            self.ori.obter_entidade(self.ctx_b, "ativo", "ativ-001")
        negados = self.auditorias(acao="indice.idor_cross_tenant", resultado="negado")
        self.assertTrue(negados)
        self.assertEqual(negados[0]["tenant_id"], TENANT_B)
        self.assertEqual(negados[0]["ator"], "analista.b")


if __name__ == "__main__":
    unittest.main()