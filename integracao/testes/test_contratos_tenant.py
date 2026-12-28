import dataclasses
import pathlib
import unittest

from testes.base import CasoBase, TENANT_A, TENANT_B
from ori_sync.contratos import ESQUEMAS, carregar_esquemas_de_disco
from ori_sync.erros import (
    ContextoAusente,
    ContextoInvalido,
    EsquemaInvalido,
    ViolacaoIsolamento,
)
from ori_sync.exemplos import indicador


class TestContextoETenant(CasoBase):
    def test_contexto_assinado_e_valido(self):
        ctx = self.ori.emitir_contexto(TENANT_A)
        self.ori.iam.verificar(ctx)
        self.assertTrue(ctx.tem_escopo("leitura"))
        self.assertTrue(ctx.tem_escopo("escrita"))

    def test_contexto_ausente_falha_fechado(self):
        with self.assertRaises(ContextoAusente):
            self.ori.buscar(None, "srv")
        self.assertTrue(self.auditorias(acao="federada.buscar", resultado="negado"))

    def test_contexto_forjado_e_recusado(self):
        forjado = dataclasses.replace(self.ctx_a, tenant_id=TENANT_B)
        with self.assertRaises(ContextoInvalido):
            self.ori.buscar(forjado, "srv")
        self.assertTrue(self.houve("federada.buscar"))

    def test_contexto_revogado_e_recusado(self):
        ctx = self.ori.emitir_contexto(TENANT_A)
        self.ori.iam.revogar(ctx)
        with self.assertRaises(ContextoInvalido):
            self.ori.obter_entidade(ctx, "ativo", "ativ-001")

    def test_sessao_detecta_troca_de_tenant(self):
        sessao = self.ori.abrir_sessao(self.ctx_a)
        sessao.usar(self.ctx_a)
        with self.assertRaises(ViolacaoIsolamento):
            sessao.usar(self.ctx_b)
        self.assertTrue(self.houve("sessao.troca_tenant"))


class TestContratos(CasoBase):
    def test_objeto_valido_passa(self):
        self.ori.publicar(self.ctx_a, "cti.indicador_novo", indicador("ioc-900"),
                          "k-900", "indicador", "cti")
        self.assertEqual(len(self.ori.listar_quarentena(self.ctx_a)), 0)

    def test_campo_obrigatorio_ausente_vai_para_quarentena(self):
        payload = indicador("ioc-901")
        del payload["valor"]
        with self.assertRaises(EsquemaInvalido):
            self.ori.publicar(self.ctx_a, "cti.indicador_novo", payload, "k-901",
                              "indicador", "cti")
        quarentena = self.ori.listar_quarentena(self.ctx_a)
        self.assertEqual(len(quarentena), 1)
        self.assertIn("valor", quarentena[0]["motivo"])
        self.assertTrue(self.houve("contrato.rejeitado"))

    def test_campo_nao_previsto_rejeitado(self):
        payload = indicador("ioc-902", campo_extra="x")
        with self.assertRaises(EsquemaInvalido):
            self.ori.publicar(self.ctx_a, "cti.indicador_novo", payload, "k-902",
                              "indicador", "cti")
        self.assertIn("campo_extra", self.ori.listar_quarentena(self.ctx_a)[0]["motivo"])

    def test_tipo_invalido_rejeitado(self):
        payload = indicador("ioc-903", confianca="alta")
        with self.assertRaises(EsquemaInvalido):
            self.ori.publicar(self.ctx_a, "cti.indicador_novo", payload, "k-903",
                              "indicador", "cti")

    def test_tenant_divergente_do_contexto(self):
        payload = indicador("ioc-904", tenant=TENANT_B)
        with self.assertRaises(EsquemaInvalido):
            self.ori.publicar(self.ctx_a, "cti.indicador_novo", payload, "k-904",
                              "indicador", "cti")
        motivos = " ".join(item["motivo"] for item in self.ori.listar_quarentena(self.ctx_a))
        self.assertIn("tenant_id divergente", motivos)
        self.assertEqual(len(self.ori.listar_quarentena(self.ctx_b)), 0)

    def test_versao_nao_suportada(self):
        with self.assertRaises(EsquemaInvalido):
            self.ori.publicar(self.ctx_a, "cti.indicador_novo", indicador("ioc-905"),
                              "k-905", "indicador", "cti", versao=2)

    def test_arquivo_de_esquemas_reflete_contratos(self):
        caminho = pathlib.Path(__file__).resolve().parents[1] / "esquemas"
        carregados = carregar_esquemas_de_disco(caminho)
        if not carregados:
            self.skipTest("diretorio esquemas ausente")
        self.assertEqual(set(carregados), set(ESQUEMAS))
        for nome, esp in ESQUEMAS.items():
            self.assertEqual(carregados[nome]["versao"], esp["versao"])
            self.assertEqual(set(carregados[nome]["campos"]), set(esp["campos"]))
            for campo, defi in esp["campos"].items():
                self.assertEqual(carregados[nome]["campos"][campo]["tipo"], defi["tipo"])
                self.assertEqual(bool(carregados[nome]["campos"][campo]["obrigatorio"]),
                                 bool(defi["obrigatorio"]))


if __name__ == "__main__":
    unittest.main()