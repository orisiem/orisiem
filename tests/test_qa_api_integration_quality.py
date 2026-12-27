#!/usr/bin/env python3
"""QA2 — integração/erro/CLI faltantes: ori_api_cli x CTI x vuln.

Somente dados sintéticos (RFC 5737, .invalid, fixtures mock, relógio
fixo), zero rede. Os defeitos de integração aqui expostos (roundtrip
multi-fonte, vuln cru, epoch/tipo inválidos, sources string, NaN,
rótulo jsonl, BOM) foram corrigidos em ``ori_api_cli``: os casos são
regressões permanentes, sem ``expectedFailure`` nesta frente.
Rode: python3 -m unittest tests.test_qa_api_integration_quality -v
"""
import io
import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from ori_api_cli import ApiError, OriApi, calcular_score, parse_momento  # noqa: E402
from ori_api_cli.cli import construir_parser, main  # noqa: E402
from ori_api_cli.fixtures import (  # noqa: E402
    AGORA_FIXTURE, alerta_sintetico, iocs_csv_sinteticos,
    iocs_json_sinteticos)
from ori_cti_connectors import fetch_all_mock, ingest_into_store  # noqa: E402
from ori_cti_connectors import parse_payload  # noqa: E402
from ori_vuln_feeds import load_demo_store, score_risk  # noqa: E402

AGORA_ISO = "2026-12-25T21:00:00Z"


def run_cli(argv, stdin_text=""):
    """Roda a CLI em processo; retorna (código, stdout, stderr)."""
    out, err = io.StringIO(), io.StringIO()
    code = main(argv, stdout=out, stderr=err, stdin=io.StringIO(stdin_text))
    return code, out.getvalue(), err.getvalue()


class TestIntegracaoCtiApi(unittest.TestCase):
    """Ponte CTI -> API: ingest_into_store e roundtrip JSON multi-fonte."""

    def test_fetch_all_mock_ingere_e_enriquece(self):
        resultado = fetch_all_mock(now=AGORA_FIXTURE)
        api = OriApi()
        entregues = ingest_into_store(resultado, api.store, now=AGORA_FIXTURE)
        self.assertEqual(entregues, len(resultado.iocs))
        self.assertEqual(len(api.store), len(resultado.iocs))
        # IP sintético presente em 4 provedores casa com o alerta fixture
        ori = api.enriquecer_alerta(alerta_sintetico(),
                                    agora=AGORA_FIXTURE)["ori"]
        ip = [m for m in ori["matches"] if m["value"] == "203.0.113.10"]
        self.assertEqual(len(ip), 1)
        self.assertEqual(sorted(ip[0]["sources"]),
                         ["abuseipdb", "misp", "opencti", "threatfox"])
        feeds = api.listar_feeds(agora=AGORA_FIXTURE)
        # nº de feeds deriva das fontes dos IOCs (provedor novo não
        # quebra a integração; o registro de provedores tem teste próprio)
        self.assertEqual(feeds["total_feeds"], len(
            {s for i in resultado.iocs for s in i.sources}))
        self.assertEqual(feeds["total_indicadores"], len(resultado.iocs))

    def test_parse_payload_um_provedor_e_rejeitados_nao_derrubam(self):
        resultado = fetch_all_mock(now=AGORA_FIXTURE)
        self.assertGreater(resultado.rejected + resultado.skipped, 0)
        api = OriApi()
        ingest_into_store(resultado, api.store, now=AGORA_FIXTURE)
        self.assertGreater(len(api.store), 0)  # quarentena não zerou a API
        unico = parse_payload("threatfox", {"query_status": "ok", "data": [
            {"ioc": "192.0.2.55:443", "ioc_type": "ip:port",
             "confidence_level": 90}]}, now=AGORA_FIXTURE)
        api2 = OriApi()
        ingest_into_store(unico, api2.store, now=AGORA_FIXTURE)
        alerta = {"severity": "high",
                  "context": {"source.ip": "192.0.2.55"}}
        self.assertEqual(api2.enriquecer_alerta(
            alerta, agora=AGORA_FIXTURE)["ori"]["total_matches"], 1)

    def test_to_record_roundtrip_preserva_fontes(self):
        # Regressão: to_record() junta fontes em "misp+opencti"; a
        # importação expande p/ um registro por fonte, sem feed '+'.
        resultado = fetch_all_mock(now=AGORA_FIXTURE)
        api = OriApi()
        r = api.importar_texto(
            json.dumps([i.to_record() for i in resultado.iocs]),
            formato="json", agora=AGORA_FIXTURE)
        self.assertFalse(any("+" in f for f in r["fontes"]), r["fontes"])
        self.assertEqual(r["fontes"], sorted(
            {s for i in resultado.iocs for s in i.sources}))

    def test_exportar_e_reimportar_preserva_fontes(self):
        # Regressão: exportar -> reimportar preserva sources e a
        # confiança por fonte (confidence_by_source), sem virar "entrada".
        api = OriApi()
        api.importar_texto(json.dumps(iocs_json_sinteticos()),
                           formato="json", agora=AGORA_FIXTURE)
        api.importar_texto(iocs_csv_sinteticos(), formato="csv",
                           agora=AGORA_FIXTURE)
        api2 = OriApi()
        r = api2.importar_texto(json.dumps(api.exportar_indicadores()),
                                formato="json", agora=AGORA_FIXTURE)
        self.assertEqual(r["total_indicadores"], 6)
        self.assertEqual(r["fontes"],
                         ["feed-sintetico-a", "feed-sintetico-b"])


class TestIntegracaoVulnApi(unittest.TestCase):
    """Ponte vuln -> score da API (cvss_severity/cvss_score/KEV/EPSS)."""

    def test_registro_vuln_convertido_manualmente_pontua(self):
        store = load_demo_store()
        topo = store.ranked()[0][0]
        self.assertEqual(score_risk(topo).band, "critical")
        # Ponte manual mínima: cvss_severity -> severity do alerta
        alerta = {**topo.to_dict(), "severity": topo.cvss_severity,
                  "context": {"vulnerability.id": topo.canonical_id}}
        score = calcular_score(alerta)
        self.assertEqual(score["componentes"]["severidade_base"], 65.0)

    def test_registro_vuln_cru_nao_e_informational(self):
        # Regressão: VulnerabilityRecord cru (CVSS 9.8, KEV, EPSS .97)
        # sem 'severity' pontua pela severidade CVSS + contexto KEV/EPSS,
        # nunca na base neutra/informational.
        topo = load_demo_store().ranked()[0][0]
        self.assertIn(calcular_score(topo.to_dict())["faixa"],
                      ("high", "critical"))

    def test_cli_sem_subcomando_vuln(self):
        with self.assertRaises(SystemExit) as ctx:
            construir_parser().parse_args(["vuln"])
        self.assertEqual(ctx.exception.code, 2)


class TestErrosApi(unittest.TestCase):
    """Erros de API/uso viram ApiError (momento, tipos, importação)."""
    def test_parse_momento_variantes(self):
        self.assertIsNone(parse_momento(None))
        self.assertIsNone(parse_momento("  "))
        self.assertEqual(parse_momento(1766700000),
                         parse_momento(1766700000000))  # s == ms
        self.assertEqual(parse_momento("2026-12-25T21:00:00").hour, 21)
        self.assertEqual(parse_momento("2026-12-25T18:00:00-03:00"),
                         parse_momento("2026-12-25T21:00:00Z"))
        for ruim in (True, [], {}, "ontem"):
            with self.assertRaises(ApiError, msg=repr(ruim)):
                parse_momento(ruim)

    def test_parse_momento_epoch_absurdo_e_apierror(self):
        # Regressão: epoch gigante vazava OSError; agora é ApiError.
        with self.assertRaises(ApiError):
            parse_momento(10 ** 20)

    def test_importar_texto_tipo_errado_e_apierror(self):
        # Regressão: bytes/None vazavam TypeError/AttributeError.
        with self.assertRaises(ApiError):
            OriApi().importar_texto(b"[]")
        with self.assertRaises(ApiError):
            OriApi().importar_texto(None)

    def test_importar_erros_de_uso(self):
        with self.assertRaises(ApiError):
            OriApi().importar_arquivos([])
        with self.assertRaises(ApiError):  # formato é case-sensitive
            OriApi().importar_texto("[]", formato="JSON")
        with self.assertRaises(ApiError):  # '-' é só da CLI
            OriApi().importar_arquivos(["-"])
        for ruim in (-1, 101, float("nan"), float("inf")):
            with self.assertRaises(ApiError, msg=str(ruim)):
                OriApi(min_confianca=ruim)

    def test_reimportar_mesmo_lote_e_idempotente(self):
        api = OriApi()
        for _ in range(2):
            r = api.importar_texto(json.dumps(iocs_json_sinteticos()),
                                   formato="json", agora=AGORA_FIXTURE)
        self.assertEqual(r["total_indicadores"], 3)


class TestScoreLimitesEEntradasHostis(unittest.TestCase):
    """Fronteiras de faixa do score e matches/fontes hostis sem quebrar."""
    def test_fronteiras_exatas_de_faixa(self):
        casos = [("low", 40, 20.0, "low"), ("medium", 60, 40.0, "medium"),
                 ("high", 80, 65.0, "high"),
                 ("critical", 80, 85.0, "critical"),
                 ("informational", 59, 19.8, "informational")]
        for sev, conf, esperado, faixa in casos:
            s = calcular_score({"severity": sev}, [{
                "type": "ipv4", "effective_confidence": conf,
                "sources": ["feed-sintetico-a"]}])
            self.assertEqual((s["score"], s["faixa"]), (esperado, faixa))

    def test_matches_hostis_sem_quebrar(self):
        with self.assertRaises(ApiError):
            calcular_score({"severity": "low"}, "abc")
        s = calcular_score({"severity": 5})  # severidade numérica: neutra
        self.assertEqual(s["componentes"]["severidade_base"], 15.0)
        s = calcular_score({"severity": "low", "ori": {"matches": "x"}})
        self.assertEqual(s["matches_considerados"], 0)  # não-lista ignora

    def test_sources_como_string_nao_vira_feeds_por_caractere(self):
        # Regressão: sources="feed-a" (string) é um feed só, nunca
        # iterado caractere a caractere com corroboração indevida.
        s = calcular_score({"severity": "low"}, [{
            "type": "ipv4", "effective_confidence": 90,
            "sources": "feed-a"}])
        self.assertEqual(s["feeds"], ["feed-a"])
        self.assertEqual(s["componentes"]["corroboracao"], 0.0)

    def test_confianca_nan_nao_vira_maxima(self):
        # Regressão: confiança NaN/inf vale 0, nunca o teto de 100.
        s = calcular_score({"severity": "low"}, [{
            "type": "ipv4", "effective_confidence": float("nan"),
            "sources": ["feed-sintetico-a"]}])
        self.assertEqual(s["componentes"]["ioc"], 0.0)


class TestEnriquecerLimites(unittest.TestCase):
    """Limites do enriquecimento: confiança mínima, revogados, precedência."""
    def _api_um_ip(self, conf=90, **extra):
        """OriApi com um único IOC de IP p/ testes de fronteira."""
        api = OriApi(min_confianca=50)
        api.importar_texto(json.dumps([{
            "type": "ipv4", "value": "203.0.113.10", "confidence": conf,
            "source": "feed-sintetico-a", **extra}]),
            formato="json", agora=AGORA_FIXTURE)
        return api

    def test_min_confianca_fronteira_inclusiva(self):
        for conf, esperado in ((49.9, 0), (50, 1), (50.1, 1)):
            ori = self._api_um_ip(conf).enriquecer_alerta(
                alerta_sintetico(), agora=AGORA_FIXTURE)["ori"]
            self.assertEqual(ori["total_matches"], esperado, conf)

    def test_revogado_nao_casa_mas_aparece_nos_feeds(self):
        api = self._api_um_ip(revoked=True)
        ori = api.enriquecer_alerta(alerta_sintetico(),
                                    agora=AGORA_FIXTURE)["ori"]
        self.assertEqual(ori["total_matches"], 0)
        feed = api.listar_feeds(agora=AGORA_FIXTURE)["feeds"][0]
        self.assertEqual((feed["ativos"], feed["revogados"]), (0, 1))
        self.assertIsNone(feed["proxima_expiracao"])

    def test_precedencia_contexto_e_conteineres(self):
        api = self._api_um_ip()
        alerta = {"severity": "low", "source.ip": "192.0.2.1",
                  "context": {"source.ip": "203.0.113.10"}}
        self.assertEqual(api.enriquecer_alerta(
            alerta, agora=AGORA_FIXTURE)["ori"]["total_matches"], 1)
        for chave in ("group_key", "fields", "event", "evento"):
            alerta = {"severidade": "alta",
                      chave: {"source.ip": "203.0.113.10"}}
            self.assertEqual(api.enriquecer_alerta(
                alerta, agora=AGORA_FIXTURE)["ori"]["total_matches"], 1,
                chave)

    def test_reenriquecer_sem_ioc_descarta_matches_antigos(self):
        # Caracterização: bloco ori é substituído; sem IOCs carregados
        # os matches anteriores somem (calcular_score os reaproveita).
        enriquecido = self._api_um_ip().enriquecer_alerta(
            alerta_sintetico(), agora=AGORA_FIXTURE)
        de_novo = OriApi().enriquecer_alerta(enriquecido,
                                             agora=AGORA_FIXTURE)
        self.assertEqual(de_novo["ori"]["total_matches"], 0)
        self.assertGreater(calcular_score(enriquecido)["score"],
                           de_novo["ori"]["score"]["score"])

    def test_carimbo_quebrado_cai_para_relogio_sem_quebrar(self):
        alerta = {**alerta_sintetico(), "created_at": "não-é-data"}
        ori = self._api_um_ip().enriquecer_alerta(alerta)["ori"]
        self.assertTrue(parse_momento(ori["enriquecido_em"]))


class TestCliErrosEIntegracao(unittest.TestCase):
    """CLI: erros com código 2, aliases/versão, BOM, saída em arquivo."""
    def test_agora_e_min_confianca_invalidos_codigo_2(self):
        code, _, err = run_cli(["listar-feeds", "--ioc", "x.json",
                                "--agora", "ontem"])
        self.assertEqual(code, 2)
        self.assertIn("erro:", err)
        for valor in ("nan", "inf", "101", "-1"):
            code, _, err = run_cli(
                ["importar-ioc", "-", "--min-confianca", valor],
                stdin_text='[{"type":"ipv4","value":"203.0.113.10"}]')
            self.assertEqual(code, 2, valor)

    def test_stdin_duplo_alerta_e_ioc_codigo_2(self):
        # '-' nos dois papéis: stdin é consumido pelo alerta e o IOC
        # vem vazio; erro claro seria melhor, mas nunca sucesso falso.
        code, out, err = run_cli(
            ["enriquecer-alerta", "-", "--ioc", "-", "--agora", AGORA_ISO],
            stdin_text=json.dumps(alerta_sintetico()))
        self.assertEqual(code, 2)
        self.assertEqual(out, "")
        self.assertIn("erro:", err)

    def test_aliases_e_versao(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "iocs.json"
            p.write_text(json.dumps(iocs_json_sinteticos()))
            for alias in ("feeds", "listar-feeds"):
                code, out, _ = run_cli([alias, "--ioc", str(p),
                                        "--agora", AGORA_ISO])
                self.assertEqual((code, json.loads(out)["total_feeds"]),
                                 (0, 2), alias)
        with self.assertRaises(SystemExit) as ctx:
            main(["--versao"], stdout=io.StringIO(), stderr=io.StringIO(),
                 stdin=io.StringIO(""))
        self.assertEqual(ctx.exception.code, 0)

    def test_fonte_padrao_jsonl_e_diretorio(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "iocs.jsonl"
            p.write_text('{"type":"ipv4","value":"203.0.113.10",'
                         '"confidence":90}\n')
            code, out, _ = run_cli(["importar-ioc", str(p),
                                    "--fonte-padrao", "feed-x",
                                    "--agora", AGORA_ISO])
            self.assertEqual((code, json.loads(out)["fontes"]),
                             (0, ["feed-x"]))
            code, _, err = run_cli(["importar-ioc", tmp])
            self.assertEqual(code, 2)
            self.assertIn("erro:", err)

    def test_extensao_jsonl_rotula_formato_jsonl(self):
        # Regressão: arquivo .jsonl é rotulado formato="jsonl".
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "iocs.jsonl"
            p.write_text('{"type":"ipv4","value":"203.0.113.10",'
                         '"confidence":90}\n')
            code, out, _ = run_cli(["importar-ioc", str(p),
                                    "--agora", AGORA_ISO])
            self.assertEqual(code, 0)
            self.assertEqual(json.loads(out)["arquivos"][0]["formato"],
                             "jsonl")

    def test_arquivo_json_com_bom_utf8_importa(self):
        # Regressão: BOM UTF-8 (exportação Windows) importa normal.
        with tempfile.TemporaryDirectory() as tmp:
            bom = Path(tmp) / "bom.json"
            bom.write_bytes(b'\xef\xbb\xbf[{"type":"ipv4",'
                            b'"value":"203.0.113.10","confidence":90}]')
            code, out, _ = run_cli(["importar-ioc", str(bom),
                                    "--agora", AGORA_ISO])
            self.assertEqual((code, json.loads(out)["aceitos"]), (0, 1))

    def test_saida_para_diretorio_codigo_2_sem_meio_arquivo(self):
        with tempfile.TemporaryDirectory() as tmp:
            code, out, err = run_cli(
                ["importar-ioc", "-", "--saida", tmp],
                stdin_text='[{"type":"ipv4","value":"203.0.113.10"}]')
            self.assertEqual(code, 2)
            self.assertIn("erro:", err)
            self.assertEqual(list(Path(tmp).glob("*.tmp")), [])

    def test_enriquecer_e_score_avisam_ioc_rejeitado(self):
        with tempfile.TemporaryDirectory() as tmp:
            bad = Path(tmp) / "bad.json"
            bad.write_text('[{"type":"ipv4","value":"999.1.1.1"}]')
            alerta = Path(tmp) / "alerta.json"
            alerta.write_text(json.dumps(alerta_sintetico()))
            code, out, _ = run_cli(["enriquecer-alerta", str(alerta),
                                    "--ioc", str(bad),
                                    "--agora", AGORA_ISO])
            self.assertEqual(code, 0)
            avisos = json.loads(out)["ori"]["avisos"]
            self.assertTrue(any("rejeitado" in a for a in avisos), avisos)
            code, out, _ = run_cli(["calcular-score", str(alerta),
                                    "--ioc", str(bad),
                                    "--agora", AGORA_ISO])
            self.assertEqual(code, 0)
            self.assertTrue(any("rejeitado" in a
                                for a in json.loads(out)["avisos"]))

    def test_importar_stdin_mais_arquivo_num_resumo(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "iocs.json"
            p.write_text(json.dumps(iocs_json_sinteticos()))
            code, out, _ = run_cli(
                ["importar-ioc", str(p), "-", "--formato-entrada", "json",
                 "--agora", AGORA_ISO],
                stdin_text='[{"type":"ipv4","value":"192.0.2.9",'
                           '"confidence":80,"source":"feed-stdin"}]')
            r = json.loads(out)
            self.assertEqual(code, 0)
            self.assertEqual(r["total_indicadores"], 4)
            self.assertIn("feed-stdin", r["fontes"])


class TestCiDependenciasDeclaradas(unittest.TestCase):
    """Regressão do CI GitHub: Python limpo sem PyYAML quebrava a suíte.

    ``siem_soar.rules``/``playbooks`` importam ``yaml``; a dependência
    precisa estar declarada (requirements + pyproject) e instalada
    pelos dois CIs antes dos testes — local com PyYAML do sistema
    escondia a falha, o runner limpo não.
    """

    def test_pyyaml_declarado_e_instalado_no_ci(self):
        raiz = Path(__file__).resolve().parents[1]
        requisitos = (raiz / "requirements.txt").read_text(
            encoding="utf-8")
        self.assertIn("PyYAML", requisitos)
        self.assertIn("PyYAML", (raiz / "pyproject.toml").read_text(
            encoding="utf-8"))
        for ci in (".github/workflows/ci.yml", ".gitlab-ci.yml"):
            texto = (raiz / ci).read_text(encoding="utf-8")
            self.assertTrue(
                "pip install -r requirements.txt" in texto
                or "pip install ." in texto
                or "pip install -e ." in texto,
                f"{ci} não instala as dependências declaradas")


if __name__ == "__main__":
    unittest.main()
