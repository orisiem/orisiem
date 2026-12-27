"""Auditoria estática de segurança (Agente Segurança de Código 1 — ORI SIEM).

Testes sintéticos, offline, sem dados reais e sem rede:
- propriedades boas atuais devem PASSAR (regressão);
- achados SEC1-01/04/05/06/07 corrigidos e promovidos a regressão comum
  (sem ``expectedFailure``). Ver relatório
  ``hidden_files/qualidade/sec1-static.md`` do goal do produto.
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
                    # yaml.load(...) sem SafeLoader é desserialização insegura;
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


class TestVulnerabilidadesCorrigidas(unittest.TestCase):
    """Regressão dos achados SEC1 do relatório sec1-static.md (corrigidos)."""

    # SEC1-01 corrigido: webhook aceita https p/ loopback/privado
    def test_webhook_recusa_destino_privado(self):
        # urlopen mockado: o teste nunca toca a rede; a recusa tem de vir
        # da validação, antes de qualquer tentativa de conexão.
        from unittest.mock import patch
        with patch("siem_soar.connectors.urllib.request.urlopen",
                   side_effect=AssertionError("não deveria conectar")):
            with self.assertRaises(ConnectorError):
                WebhookConnector(dry_run=False).run(
                    {"url": "https://127.0.0.1:8443/admin",
                     "token_env": "SIEM_TOKEN"})

    # SEC1-04 corrigido: newline em reason injeta linha na blocklist
    def test_blocklist_sanitiza_motivo(self):
        linha = BlocklistConnector(dry_run=True).run(
            {"ip": "203.0.113.9", "reason": "x\n198.51.100.1 # injetado"}
        )["would_block"]
        self.assertNotIn("\n", linha)

    # SEC1-05 corrigido: action absoluto escapa do base_dir
    def test_file_connector_contem_no_base_dir(self):
        with tempfile.TemporaryDirectory() as td:
            base = Path(td) / "base"
            base.mkdir()
            resultado = FileConnector(str(Path(td) / "fora"),
                                      base_dir=base).run({"text": "sintetico"})
            self.assertTrue(
                Path(resultado["path"]).resolve().is_relative_to(base.resolve()))

    # SEC1-06 corrigido: linha >4KiB como texto derruba o conector
    def test_jsonl_aceita_linha_longa_como_texto(self):
        eventos = list(JsonlConnector().read('{"message":"' + "x" * 5000 + '"}'))
        self.assertEqual(len(eventos), 1)

    # SEC1-07 corrigido: regex inválida deveria virar RuleError
    def test_regex_invalida_vira_erro_de_regra(self):
        with self.assertRaises(RuleError):
            match_value("abc", "[", "re")

    # SEC1-07 corrigido: condição profunda não pode dar RecursionError
    def test_condicao_profunda_nao_estoura_pilha(self):
        try:
            eval_condition("not " * 3000 + "sel", {"sel": True})
        except RuleError:
            pass  # recusar com erro de regra é aceitável; RecursionError não


class TestRegressaoSegurancaCodigo(unittest.TestCase):
    """SSRF/injeção/traversal/segredo/auth fail-closed (sem rede real)."""

    def test_webhook_variantes_ssrf_recusadas_sem_conectar(self):
        from unittest.mock import patch
        urls = [
            "https://169.254.169.254/latest/meta-data/",  # metadata cloud
            "https://[::1]/admin", "https://10.0.0.5/hook",
            "https://localhost/hook", "https://app.local/hook",
            "https://user:pass@203.0.113.10/hook",  # credencial na URL
            "https://[::ffff:127.0.0.1]/hook",  # IPv4-mapped loopback
        ]
        with patch("siem_soar.connectors.urllib.request.build_opener",
                   side_effect=AssertionError("não deveria conectar")):
            for url in urls:
                with self.assertRaises(ConnectorError, msg=url):
                    WebhookConnector(dry_run=False).run({"url": url})

    def test_webhook_hostname_resolvendo_p_privado_recusado(self):
        from unittest.mock import patch
        fake_dns = [(2, 1, 6, "", ("10.0.0.9", 443))]
        with patch("siem_soar.connectors.socket.getaddrinfo",
                   return_value=fake_dns), \
                patch("siem_soar.connectors.urllib.request.build_opener",
                      side_effect=AssertionError("não deveria conectar")):
            with self.assertRaises(ConnectorError):
                WebhookConnector(dry_run=False).run(
                    {"url": "https://hooks.example.invalid/x"})

    def test_webhook_token_env_fail_closed(self):
        from unittest.mock import patch
        # nome arbitrário exfiltraria segredo do processo p/ a URL
        with patch.dict("os.environ", {"AWS_SECRET_ACCESS_KEY": "sintetico"}):
            with self.assertRaises(ConnectorError):
                WebhookConnector(dry_run=False,
                                 allowed_hosts=["127.0.0.1"]).run(
                    {"url": "https://127.0.0.1/hook",
                     "token_env": "AWS_SECRET_ACCESS_KEY"})
        # env nomeada e ausente: nunca enviar sem autenticação em silêncio
        with patch.dict("os.environ", {}, clear=True):
            with self.assertRaises(ConnectorError):
                WebhookConnector(dry_run=False,
                                 allowed_hosts=["127.0.0.1"]).run(
                    {"url": "https://127.0.0.1/hook",
                     "token_env": "SIEM_TOKEN"})

    def test_blocklist_injecao_e_redes_internas(self):
        linha = BlocklistConnector(dry_run=True).run(
            {"ip": "203.0.113.9", "reason": "x\r\n198.51.100.1\t# y"})["would_block"]
        self.assertNotIn("\r", linha)
        self.assertNotIn("\n", linha)
        for ip in ("100.64.0.1", "::ffff:10.0.0.1", "0.0.0.0", "198.18.0.1"):
            with self.assertRaises(ConnectorError, msg=ip):
                BlocklistConnector(dry_run=True).run({"ip": ip})
        for minutes in (True, 1.5, 0, 999_999):
            with self.assertRaises(ConnectorError, msg=repr(minutes)):
                BlocklistConnector(dry_run=True).run(
                    {"ip": "203.0.113.9", "minutes": minutes})

    def test_blocklist_dedup_exato_nao_substring(self):
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "blocklist.txt"
            path.write_text("203.0.113.99 # ttl=60m motivo=soar\n", encoding="utf-8")
            BlocklistConnector(dry_run=False, path=path).run({"ip": "203.0.113.9"})
            self.assertEqual(len(path.read_text(encoding="utf-8").splitlines()), 2)

    def test_file_connector_traversal_e_symlink(self):
        with tempfile.TemporaryDirectory() as td:
            base = Path(td) / "base"
            base.mkdir()
            resultado = FileConnector("../fora", base_dir=base).run({"text": "x"})
            self.assertTrue(Path(resultado["path"]).resolve().is_relative_to(
                base.resolve()))
            with self.assertRaises(ConnectorError):
                FileConnector("..", base_dir=base).run({"text": "x"})
            fora = Path(td) / "fora.jsonl"
            fora.write_text("intacto\n", encoding="utf-8")
            (base / "notify_file.jsonl").symlink_to(fora)
            with self.assertRaises(ConnectorError):
                FileConnector("notify.file", base_dir=base).run({"text": "x"})
            self.assertEqual(fora.read_text(encoding="utf-8"), "intacto\n")

    def test_syslog_linha_longa_como_texto(self):
        from siem_soar.connectors import SyslogConnector
        eventos = list(SyslogConnector().read("x" * 5000))
        self.assertEqual(len(eventos), 1)

    def test_condicao_parenteses_e_selecao_profunda(self):
        with self.assertRaises(RuleError):
            eval_condition("(" * 200 + "sel" + ")" * 200, {"sel": True})
        from siem_soar.models import Event
        from siem_soar.rules import match_selection
        selecao: object = {"event.action": "logon"}
        for _ in range(50):
            selecao = [selecao]
        with self.assertRaises(RuleError):
            match_selection(Event.from_dict({"event.action": "logon"}), selecao)

    def test_auth_fail_closed_rede_ausente_e_saml_invalido(self):
        from siem_soar.tenancy import (
            AuthorizationError, PolicyEngine, Principal, RoleAssignment,
            SamlClaimsAdapter, Tenant, TenantEnvironment, TenantUser)
        tenant = Tenant("cliente-a", "Cliente A", require_mfa=False,
                        allowed_networks=("rede-vpn",))
        engine = PolicyEngine({tenant.tenant_id: tenant})
        principal = Principal(
            user=TenantUser("n2", "N2"),
            assignments=(RoleAssignment("n2", "analyst_n2", "cliente-a"),),
            mfa_verified=True, network="")  # rede desconhecida != liberada
        self.assertFalse(engine.authorize(
            principal, "alerts:read",
            TenantEnvironment("cliente-a")).allowed)
        adapter = SamlClaimsAdapter(issuer="idp", audience="ori-siem-sp")
        with self.assertRaises(AuthorizationError):
            adapter.to_claims({"issuer": "idp", "audience": "ori-siem-sp",
                               "name_id": "n2",
                               "not_on_or_after": "data-invalida"})

    def test_dashboard_tem_csp(self):
        html = (ROOT / "frontend" / "dashboard" / "index.html").read_text(
            encoding="utf-8")
        self.assertIn("Content-Security-Policy", html)
        self.assertIn("default-src 'none'", html)
        self.assertIn("connect-src 'none'", html)


if __name__ == "__main__":
    unittest.main()
