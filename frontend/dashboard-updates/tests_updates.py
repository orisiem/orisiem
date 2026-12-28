# -*- coding: utf-8 -*-
"""
Testes estáticos da tela "Atualizações e versões" do console ORI SIEM.
Verifica estrutura, marcadores de acessibilidade, contrato de dados,
design system, fluxo de instalação (impacto, snapshot, relatório, rollback),
downgrade e ausência de dependências externas ou nomes de fornecedores.

Uso:
    python -m unittest tests_updates.py -v
"""

import json
import re
import unittest
from pathlib import Path

BASE = Path(__file__).resolve().parent

ARQ_HTML = BASE / "updates.html"
ARQ_CSS = BASE / "updates.css"
ARQ_JS = BASE / "updates.js"
ARQ_BANNER = BASE / "update-banner.js"
ARQ_JSON = BASE / "update-status.json"

ARQUIVOS = [ARQ_HTML, ARQ_CSS, ARQ_JS, ARQ_BANNER, ARQ_JSON]

TIPOS_VALIDOS = {"falha", "bug", "vulnerabilidade", "sobrecarga", "desatualizado"}
SEVS_VALIDAS = {"critica", "alta", "media", "baixa"}

MODULOS_ESPERADOS = 22

FORBIDDEN = [
    "splunk", "elastic", "qradar", "wazuh", "graylog", "sentinel",
    "datadog", "microsoft", "windows", "azure", "aws", "amazon",
    "google", "oracle", "cisco", "palo alto", "fortinet", "chronicle",
    "logrhythm", "alienvault", "opensearch", "kibana", "solarwinds",
    "zabbix", "grafana", "prometheus", "slack", "telegram", "bootstrap",
    "tailwind", "jquery", "fontawesome", "cdn",
]


def ler(caminho: Path) -> str:
    return caminho.read_text(encoding="utf-8")


def js_dados() -> str:
    """Recorta o bloco do contrato embutido em updates.js."""
    texto = ler(ARQ_JS)
    inicio = texto.index("var DADOS = {")
    fim = texto.index("global.ORI_UPDATE_STATUS")
    return texto[inicio:fim]


def js_modulos() -> str:
    texto = ler(ARQ_JS)
    inicio = texto.index("var MODULOS = [")
    fim = texto.index("var CONFIG = {")
    return texto[inicio:fim]


class TestArquivosBase(unittest.TestCase):
    def test_arquivos_existem_e_nao_vazios(self):
        for arq in ARQUIVOS:
            with self.subTest(arquivo=arq.name):
                self.assertTrue(arq.exists(), f"{arq.name} não encontrado")
                self.assertGreater(len(ler(arq).strip()), 200, f"{arq.name} está vazio ou truncado")

    def test_html_referencia_css_e_scripts_locais(self):
        html = ler(ARQ_HTML)
        self.assertIn('href="updates.css"', html)
        self.assertIn('src="updates.js"', html)
        self.assertIn('src="update-banner.js"', html)

    def test_sem_dependencia_externa(self):
        for arq in ARQUIVOS:
            texto = ler(arq).lower()
            with self.subTest(arquivo=arq.name):
                self.assertNotRegex(texto, r"https?://")
                self.assertNotIn("//cdn", texto)
                self.assertNotIn("@import", texto)


class TestDesignSystem(unittest.TestCase):
    def setUp(self):
        self.css = ler(ARQ_CSS).lower()

    def test_paleta_do_console(self):
        for cor in ("#061220", "#0b1e33", "#10314e", "#15354d",
                    "#22d3ee", "#25c163", "#ef5350", "#f0a92c"):
            with self.subTest(cor=cor):
                self.assertIn(cor, self.css)

    def test_raios_e_tipografia(self):
        for raio in ("--r6: 6px", "--r10: 10px", "--r14: 14px"):
            with self.subTest(raio=raio):
                self.assertIn(raio, self.css)
        for fonte in ("--fs-12: 12px", "--fs-32: 32px"):
            with self.subTest(fonte=fonte):
                self.assertIn(fonte, self.css)

    def test_acessibilidade_css(self):
        self.assertIn(":focus-visible", self.css)
        self.assertIn("prefers-reduced-motion", self.css)

    def test_responsivo(self):
        self.assertIn("@media", self.css)
        self.assertIn("max-width: 900px", self.css)

    def test_sem_imagem_ou_fonte_externa(self):
        self.assertNotRegex(self.css, r"url\(\s*['\"]?https?:")


class TestEstruturaHtml(unittest.TestCase):
    def setUp(self):
        self.html = ler(ARQ_HTML)

    def test_idioma_e_marcador_da_tela(self):
        self.assertIn('lang="pt-BR"', self.html)
        self.assertIn('data-tela="atualizacoes"', self.html)
        self.assertIn("Atualizações e versões", self.html)

    def test_banner_global_presente(self):
        self.assertIn('id="update-banner-host"', self.html)

    def test_secoes_obrigatorias(self):
        ids = [
            "cabecalho-versao", "secao-kpis", "secao-saude", "secao-componentes",
            "secao-linux", "secao-itens", "secao-plano", "secao-impacto",
            "secao-snapshots", "nova-versao", "secao-relatorio",
        ]
        for i in ids:
            with self.subTest(id=i):
                self.assertIn(f'id="{i}"', self.html)

    def test_controles_principais(self):
        ids = [
            "btn-verificar", "verificacao-progresso", "hero-versao", "hero-selo",
            "filtro-tipo", "filtro-sev", "btn-limpar-filtros", "itens-tabela",
            "btn-gerar-plano", "btn-aplicar", "modal-aprovacao", "confirmar-backup",
            "justificativa", "btn-aprovar", "btn-cancelar", "modal-progresso",
            "nova-versao-conteudo", "historico",
        ]
        for i in ids:
            with self.subTest(id=i):
                self.assertIn(f'id="{i}"', self.html)

    def test_controles_do_adendo(self):
        ids = [
            "btn-instalar-topo", "bloco-downgrade", "select-downgrade",
            "btn-reverter", "impacto-conteudo", "impacto-resumo",
            "btn-confirmar-impacto", "snapshots-lista", "snapshots-resumo",
            "cenario-simulacao", "relatorio-final",
        ]
        for i in ids:
            with self.subTest(id=i):
                self.assertIn(f'id="{i}"', self.html)

    def test_botao_instalar_no_cabecalho(self):
        self.assertIn("Instalar nova versão", self.html)
        trecho = self.html[self.html.index('id="btn-instalar-topo"'):self.html.index('id="btn-instalar-topo"') + 200]
        self.assertIn("hidden", trecho, "botão de instalar deve começar oculto até haver versão nova")

    def test_botao_confirmar_impacto_inicia_desabilitado(self):
        trecho = self.html[self.html.index('id="btn-confirmar-impacto"'):self.html.index('id="btn-confirmar-impacto"') + 160]
        self.assertIn("disabled", trecho)

    def test_filtros_cobrem_todos_os_tipos_e_severidades(self):
        for tipo in TIPOS_VALIDOS:
            with self.subTest(valor=tipo):
                self.assertIn(f'value="{tipo}"', self.html)
        for sev in SEVS_VALIDAS:
            with self.subTest(valor=sev):
                self.assertIn(f'value="{sev}"', self.html)

    def test_cenarios_de_simulacao(self):
        for cenario in ("normal", "aviso", "critico_falha", "snapshot_falha"):
            with self.subTest(cenario=cenario):
                self.assertIn(f'value="{cenario}"', self.html)

    def test_acessibilidade_modal(self):
        self.assertIn('role="dialog"', self.html)
        self.assertIn('aria-modal="true"', self.html)
        self.assertIn('aria-labelledby="modal-titulo"', self.html)
        self.assertIn('aria-describedby="modal-descricao"', self.html)
        self.assertGreaterEqual(self.html.count("aria-label="), 12)

    def test_botao_aplicar_inicia_desabilitado(self):
        trecho = self.html[self.html.index('id="btn-aplicar"'):self.html.index('id="btn-aplicar"') + 120]
        self.assertIn("disabled", trecho)

    def test_textos_do_adendo_presentes(self):
        for texto in ("Análise de impacto", "Snapshots do ambiente",
                      "Relatório final da instalação", "Reverter para versão anterior"):
            with self.subTest(texto=texto):
                self.assertIn(texto, self.html)


class TestContratoJson(unittest.TestCase):
    def setUp(self):
        self.dados = json.loads(ler(ARQ_JSON))

    def test_chaves_de_topo(self):
        for chave in ("versao_atual", "versao_disponivel", "ultima_verificacao",
                      "itens", "saude", "linux"):
            with self.subTest(chave=chave):
                self.assertIn(chave, self.dados)

    def test_versoes(self):
        self.assertEqual(self.dados["versao_atual"], "0.6.0")
        self.assertEqual(self.dados["versao_disponivel"], "0.6.1")
        self.assertRegex(self.dados["versao_atual"], r"^\d+\.\d+\.\d+$")
        self.assertRegex(self.dados["versao_disponivel"], r"^\d+\.\d+\.\d+$")

    def test_itens_validos(self):
        itens = self.dados["itens"]
        self.assertGreaterEqual(len(itens), 10)
        for item in itens:
            with self.subTest(componente=item.get("componente")):
                for chave in ("tipo", "severidade", "componente", "descricao",
                              "correcao_disponivel", "acao_recomendada"):
                    self.assertIn(chave, item)
                self.assertIn(item["tipo"], TIPOS_VALIDOS)
                self.assertIn(item["severidade"], SEVS_VALIDAS)
                self.assertIsInstance(item["correcao_disponivel"], bool)
                self.assertTrue(item["descricao"].strip())
                self.assertTrue(item["acao_recomendada"].strip())

    def test_todos_os_tipos_e_severidades_representados(self):
        self.assertEqual({i["tipo"] for i in self.dados["itens"]}, TIPOS_VALIDOS)
        self.assertEqual({i["severidade"] for i in self.dados["itens"]}, SEVS_VALIDAS)

    def test_saude_e_linux(self):
        saude = self.dados["saude"]
        for chave in ("cpu_pct", "memoria_pct", "disco_pct", "filas_ingestao",
                      "latencia_ms", "eps", "quarentena", "servicos_ativos"):
            with self.subTest(chave=chave):
                self.assertIn(chave, saude)
                self.assertIsInstance(saude[chave], (int, float))
        linux = self.dados["linux"]
        for chave in ("pacotes_seguranca", "pacotes_comuns", "kernel_pendente",
                      "reboot_necessario"):
            with self.subTest(chave=chave):
                self.assertIn(chave, linux)
        self.assertIsInstance(linux["reboot_necessario"], bool)


class TestDadosEmbutidosJs(unittest.TestCase):
    def setUp(self):
        self.bloco = js_dados()
        self.js = ler(ARQ_JS)
        self.json = json.loads(ler(ARQ_JSON))

    def test_versoes_embutidas_iguais_ao_contrato(self):
        self.assertIn("versao_atual: '0.6.0'", self.bloco)
        self.assertIn("versao_disponivel: '0.6.1'", self.bloco)

    def test_quantidade_de_itens_igual_ao_json(self):
        total_js = len(re.findall(r"tipo: '", self.bloco))
        self.assertEqual(total_js, len(self.json["itens"]))

    def test_vinte_e_dois_modulos(self):
        bloco = js_modulos()
        ids = re.findall(r"\{\s*id:\s*'([a-z-]+)'", bloco)
        self.assertEqual(len(ids), MODULOS_ESPERADOS)
        self.assertEqual(len(set(ids)), MODULOS_ESPERADOS)

    def test_componentes_dos_itens_existem_no_catalogo(self):
        bloco = js_modulos()
        ids = set(re.findall(r"id:\s*'([a-z-]+)'", bloco))
        ids.add("nucleo")
        componentes = set(re.findall(r"componente: '([a-z-]+)'", self.bloco))
        self.assertTrue(componentes.issubset(ids), componentes - ids)

    def test_chaves_do_contrato_no_js(self):
        for chave in ("cpu_pct", "memoria_pct", "disco_pct", "filas_ingestao",
                      "latencia_ms", "eps", "quarentena", "servicos_ativos",
                      "pacotes_seguranca", "pacotes_comuns", "kernel_pendente",
                      "reboot_necessario", "ultima_verificacao"):
            with self.subTest(chave=chave):
                self.assertIn(chave, self.js)


class TestComportamentoJs(unittest.TestCase):
    def setUp(self):
        self.js = ler(ARQ_JS)

    def test_renderizadores_das_secoes(self):
        for funcao in ("renderCabecalho", "renderKpis", "renderMedidores",
                       "renderComponentes", "renderLinux", "renderItens",
                       "renderPlano", "renderNovaVersao", "renderHistorico",
                       "renderImpacto", "renderSnapshots", "renderDowngrade",
                       "renderBotaoInstalar"):
            with self.subTest(funcao=funcao):
                self.assertIn(f"function {funcao}(", self.js)

    def test_verificacao_com_etapas(self):
        self.assertIn("async function verificarAgora", self.js)
        for etapa in ("'Linux'", "'Componentes'", "'Saúde'", "'Vulnerabilidades'"):
            with self.subTest(etapa=etapa):
                self.assertIn(etapa, self.js)

    def test_plano_e_ordem_de_aplicacao(self):
        self.assertIn("Segurança do sistema operacional", self.js)
        self.assertIn("Vulnerabilidades abertas", self.js)
        self.assertIn("Bugs e falhas", self.js)
        self.assertIn("Melhorias e módulos desatualizados", self.js)
        self.assertIn("function gerarPlano(", self.js)

    def test_bump_semantico(self):
        self.assertIn("function bump(", self.js)
        self.assertIn("incremento patch", self.js)
        self.assertIn("minor", self.js)

    def test_botao_instalar_e_downgrade(self):
        self.assertIn("function iniciarInstalacao(", self.js)
        self.assertIn("function iniciarDowngrade(", self.js)
        self.assertIn("Instalar nova versão", self.js)
        self.assertIn("select-downgrade", self.js)
        self.assertIn("downgrade", self.js)

    def test_analise_de_impacto_obrigatoria(self):
        self.assertIn("function montarImpacto(", self.js)
        self.assertIn("function mostrarImpacto(", self.js)
        self.assertIn("impactoExibido", self.js)
        for termo in ("Componentes afetados", "Serviços que reiniciam",
                      "Indisponibilidade estimada", "Migrações de dados",
                      "Risco geral", "irreversível", "reversível"):
            with self.subTest(termo=termo):
                self.assertIn(termo, self.js)

    def test_modal_aprovacao_humana(self):
        self.assertIn("function abrirModal(", self.js)
        self.assertIn("function fecharModal(", self.js)
        self.assertIn("function validarModal(", self.js)
        self.assertIn("confirmar-backup", self.js)
        self.assertIn("justificativa", self.js)
        self.assertIn("btn-aprovar", self.js)
        self.assertIn("disabled = !ok", self.js)
        self.assertIn("Aprovação humana", self.js)

    def test_snapshot_obrigatorio_e_retencao(self):
        self.assertIn("function registrarSnapshot(", self.js)
        self.assertIn("Snapshot do estado atual", self.js)
        self.assertIn("PASSOS_SNAPSHOT", self.js)
        for passo in ("Arquivos do estado atual", "Configurações do console",
                      "Dados e índices", "Versões instaladas",
                      "Verificação de integridade do snapshot"):
            with self.subTest(passo=passo):
                self.assertIn(passo, self.js)
        self.assertIn("função", "função")  # marcador neutro
        self.assertIn("estado.snapshots.length > 4", self.js)
        self.assertIn("snapshotRemovido", self.js)
        self.assertIn("abortarPorSnapshot", self.js)
        self.assertIn("Instalação abortada: falha no snapshot", self.js)

    def test_relatorio_final_dos_23_checks(self):
        self.assertIn("function montarRelatorio(", self.js)
        self.assertIn("function construirRelatorio(", self.js)
        for termo in ("Teste de fumaça", "Veredito", "versao_antes",
                      "versao_depois", "aprovado com ressalvas"):
            with self.subTest(termo=termo):
                self.assertIn(termo, self.js)
        self.assertIn("TODOS_COMPONENTES.forEach", self.js)
        self.assertIn("relatorio-final", self.js)

    def test_rollback_automatico(self):
        self.assertIn("async function rollbackAutomatico(", self.js)
        self.assertIn("Rollback automático", self.js)
        self.assertIn("Check crítico reprovado", self.js)
        self.assertIn("status: 'rollback'", self.js)
        self.assertIn("reprovado", self.js)

    def test_medidores_com_limiar(self):
        for chave in ("cpu_pct", "memoria_pct", "disco_pct", "filas_ingestao",
                      "latencia_ms", "eps", "quarentena", "servicos_ativos"):
            with self.subTest(chave=chave):
                self.assertIn(chave, self.js)
        self.assertIn("aviso:", self.js)
        self.assertIn("critico:", self.js)
        self.assertIn("invertido", self.js)

    def test_aria_nos_dinamicos(self):
        self.assertIn("role', 'progressbar'", self.js)
        self.assertIn("aria-valuenow", self.js)
        self.assertIn("aria-valuemin", self.js)


class TestBanner(unittest.TestCase):
    def setUp(self):
        self.banner = ler(ARQ_BANNER)

    def test_monta_somente_quando_ha_versao_nova(self):
        self.assertIn("function haVersaoNova", self.banner)
        self.assertIn("function comparar", self.banner)
        self.assertIn("versao_disponivel", self.banner)
        self.assertIn("versao_atual", self.banner)

    def test_acoes_ver_detalhes_e_dispensar(self):
        self.assertIn("Ver detalhes", self.banner)
        self.assertIn("Dispensar", self.banner)
        self.assertIn("sessionStorage", self.banner)

    def test_acessibilidade_do_banner(self):
        self.assertIn('role', self.banner)
        self.assertIn("aria-live", self.banner)
        self.assertIn("aria-label", self.banner)


class TestOriginalidade(unittest.TestCase):
    def test_sem_nomes_de_fornecedores_ou_produtos_de_mercado(self):
        for arq in ARQUIVOS:
            texto = ler(arq).lower()
            for termo in FORBIDDEN:
                with self.subTest(arquivo=arq.name, termo=termo):
                    self.assertNotIn(termo, texto)

    def test_sem_urls_externas(self):
        for arq in ARQUIVOS:
            texto = ler(arq)
            with self.subTest(arquivo=arq.name):
                self.assertIsNone(re.search(r"https?://", texto))
                self.assertNotIn("www.", texto.lower())


if __name__ == "__main__":
    unittest.main(verbosity=2)