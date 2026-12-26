"""Auditoria estática de segurança (Agente Segurança de Código 1 — ORI SIEM).

Testes sintéticos, offline, sem dados reais e sem rede:
- propriedades boas atuais devem PASSAR (regressão);
- vulnerabilidades conhecidas ficam como ``expectedFailure``: quando a
  correção entrar, o teste vira "unexpected success" e deve ser promovido
  a teste comum (remover o decorador).

Nesta revisão, 4 itens foram corrigidos em connectors.py e promovidos:
SSRF no webhook, injeção por newline na blocklist, confinamento de
caminho no FileConnector e linha JSONL longa. Restam 2 ``expectedFailure``
(regex inválida e condição profunda), a corrigir em rules.py.
"""
from __future__ import annotations

import ast
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from siem_soar.connectors import (  # noqa: E402
    BlocklistConnector, ConnectorError, FileConnector, JsonlConnector,
    WebhookConnector,
)
from siem_soar.ingest import parse_any  # noqa: E402
from siem_soar.playbooks import render  # noqa: E402
from siem_soar.rules import RuleError, eval_condition, match_value  # noqa: E402

SRC_PY = sorted(
    p for p in (ROOT / "src").rglob("*.py") if "__pycache__" not in p.parts
) + [ROOT / "backend" / "mvp.py"]


class TestVarreduraEstatica(unittest.TestCase):
    """AST: nada de eval/exec/pickle/subprocess/yaml.load inseguro em produção."""

    def test_sem_chamadas_perigosas(self):
        proibidas = {"eval", "exec", "__import__", "compile"}
        for path in SRC_PY:
            tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
            for node in ast.walk(tree):
                if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
                    self.assertNotIn(
                        node.func.id, proibidas,
                        f"{path.relative_to(ROOT)}:{node.lineno} chama {node.func.id}()")
                if isinstance(node, (ast.Import, ast.ImportFrom)):
                    modulos = [a.name for a in node.names] + (
                        [node.module] if isinstance(node, ast.ImportFrom) and node.module else [])
                    for mod in modulos:
                        self.assertNotIn(
                            (mod or "").split(".")[0],
                            {"pickle", "marshal", "shelve", "subprocess"},
                            f"{path.relative_to(ROOT)}:{node.lineno} importa {mod}")
                if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
                    # yaml.load(...) sem SafeLoader é deserialização insegura;
                    # o código usa yaml.safe_load_all — manter assim.
                    self.assertFalse(
                        node.func.attr == "load"
                        and isinstance(node.func.value, ast.Name)
                        and node.func.value.id == "yaml",
                        f"{path.relative_to(ROOT)}:{node.lineno} usa yaml.load")

    def test_dashboard_sem_sinks_classicos(self):
        js = (ROOT / "frontend" / "dashboard" / "app.js").read_text(encoding="utf-8")
        for sink in ("document.write", "eval(", "localStorage", "sessionStorage",
                     "document.cookie", "insertAdjacentHTML"):
            self.assertNotIn(sink, js, f"dashboard usa {sink}")
        self.assertIn("const esc =", js)  # escape central existe e é usado


class TestPropriedadesBoas(unittest.TestCase):
    """Propriedades seguras atuais (regressão): webhook, blocklist, XML, template."""

    def test_webhook_http_recusado_fora_do_dry_run(self):
        with self.assertRaises(ConnectorError):
            WebhookConnector(dry_run=False).run({"url": "http://exemplo.invalid/x"})

    def test_blocklist_recusa_ip_interno(self):
        for ip in ("127.0.0.1", "10.0.0.5", "192.168.1.1", "::1"):
            with self.assertRaises(ConnectorError):
                BlocklistConnector(dry_run=True).run({"ip": ip})

    def test_xml_com_doctype_vai_para_quarentena(self):
        payload = ('<?xml version="1.0"?><!DOCTYPE r [<!ENTITY x "y">]>'
                   "<Event><System><EventID>4625</EventID></System></Event>")
        resultado = parse_any(payload)
        self.assertIsNone(resultado.event)
        self.assertIsNotNone(resultado.quarantine)

    def test_template_nao_acessa_atributos_python(self):
        contexto = {"alert": {"context": {"source.ip": "203.0.113.10"}}}
        self.assertEqual(render("{{ alert.context.source.ip }}", contexto),
                         "203.0.113.10")
        self.assertIsNone(render("{{ alert.__class__ }}", contexto))


class TestVulnerabilidadesConhecidas(unittest.TestCase):
    """Cada expectedFailure = achado aberto; promover quando corrigido."""

    @unittest.expectedFailure  # SEC1-07: regex inválida deveria virar RuleError
    def test_regex_invalida_vira_erro_de_regra(self):
        with self.assertRaises(RuleError):
            match_value("abc", "[", "re")

    @unittest.expectedFailure  # SEC1-07: condição profunda não pode dar RecursionError
    def test_condicao_profunda_nao_estoura_pilha(self):
        try:
            eval_condition("not " * 3000 + "sel", {"sel": True})
        except RuleError:
            pass  # recusar com erro de regra é aceitável; RecursionError não

    def test_webhook_recusa_destino_privado(self):
        from unittest.mock import patch
        with patch("siem_soar.connectors.urllib.request.urlopen",
                   side_effect=AssertionError("não deveria conectar")):
            with self.assertRaises(ConnectorError):
                WebhookConnector(dry_run=False).run(
                    {"url": "https://127.0.0.1:8443/admin",
                     "token_env": "SIEM_TOKEN"})

    def test_blocklist_sanitiza_motivo(self):
        linha = BlocklistConnector(dry_run=True).run(
            {"ip": "203.0.113.9", "reason": "x\n198.51.100.1 # injetado"}
        )["would_block"]
        self.assertNotIn("\n", linha)

    def test_file_connector_conte_no_base_dir(self):
        with tempfile.TemporaryDirectory() as td:
            base = Path(td) / "base"
            base.mkdir()
            resultado = FileConnector(str(Path(td) / "fora"),
                                      base_dir=base).run({"text": "sintetico"})
            self.assertTrue(
                Path(resultado["path"]).resolve().is_relative_to(base.resolve()))

    def test_jsonl_aceita_linha_longa_como_texto(self):
        eventos = list(JsonlConnector().read('{"message":"' + "x" * 5000 + '"}'))
        self.assertEqual(len(eventos), 1)


if __name__ == "__main__":
    unittest.main()
