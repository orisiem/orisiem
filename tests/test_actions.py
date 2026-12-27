"""Testes das acoes SOAR embutidas e do limitador de taxa."""
from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from orisiem.actions import default_registry
from orisiem.errors import ConnectorError
from orisiem.ratelimit import FixedWindowLimiter


class TestAcoesPadrao(unittest.TestCase):
    """Acoes do registro padrao: dry-run, confinamento e validacao de destino."""

    def test_webhook_dry_run_nao_envia(self):
        """Em dry-run, webhook devolve dry_run sem tocar a rede."""
        registry = default_registry(dry_run=True)
        result = registry.run("notify.webhook",
                              {"url": "https://exemplo.invalid/hook", "text": "x"})
        self.assertEqual(result["status"], "dry_run")

    def test_webhook_recusa_http(self):
        """Fora do dry-run, webhook sem https e recusado."""
        registry = default_registry(dry_run=False)
        with self.assertRaises(ConnectorError):
            registry.run("notify.webhook", {"url": "http://exemplo.invalid/hook"})

    def test_webhook_recusa_destino_interno(self):
        """Fora do dry-run, webhook para loopback e recusado antes de conectar."""
        registry = default_registry(dry_run=False)
        with self.assertRaises(ConnectorError):
            registry.run("notify.webhook", {"url": "https://127.0.0.1:8443/admin"})

    def test_blocklist_recusa_ip_interno(self):
        """Blocklist recusa loopback e faixas privadas."""
        registry = default_registry(dry_run=True)
        for ip in ("127.0.0.1", "10.0.0.5", "192.168.1.1", "::1"):
            with self.assertRaises(ConnectorError):
                registry.run("firewall.block_ip", {"ip": ip})

    def test_blocklist_sanitiza_motivo(self):
        """Quebra de linha no motivo nao injeta linha na blocklist."""
        registry = default_registry(dry_run=True)
        linha = registry.run(
            "firewall.block_ip",
            {"ip": "203.0.113.9", "reason": "x\n198.51.100.1 # injetado"})["would_block"]
        self.assertNotIn("\n", linha)

    def test_notify_file_confinado_ao_base_dir(self):
        """Arquivo de saida fica dentro do diretorio base."""
        with tempfile.TemporaryDirectory() as td:
            registry = default_registry(dry_run=True, base_dir=td)
            result = registry.run("case.add_note", {"text": "nota"})
            self.assertTrue(
                Path(result["path"]).resolve().is_relative_to(Path(td).resolve()))

    def test_enrich_ip_classifica(self):
        """Enriquecimento classifica privado e publico."""
        registry = default_registry(dry_run=True)
        self.assertEqual(registry.run("enrich.ip", {"ip": "10.0.0.5"})["escopo"], "privado")
        self.assertEqual(registry.run("enrich.ip", {"ip": "8.8.8.8"})["escopo"], "publico")


class TestRateLimit(unittest.TestCase):
    """Janela fixa por chave."""

    def test_permite_ate_o_limite(self):
        """Permite N na janela e bloqueia a N+1."""
        limiter = FixedWindowLimiter(2, 60.0)
        self.assertTrue(limiter.allow("k", now=0.0))
        self.assertTrue(limiter.allow("k", now=1.0))
        self.assertFalse(limiter.allow("k", now=2.0))

    def test_nova_janela_libera(self):
        """Depois da janela, a chave volta a ser aceita."""
        limiter = FixedWindowLimiter(1, 60.0)
        self.assertTrue(limiter.allow("k", now=0.0))
        self.assertFalse(limiter.allow("k", now=30.0))
        self.assertTrue(limiter.allow("k", now=61.0))

    def test_limite_zero_desliga(self):
        """Limite zero desativa o limitador."""
        limiter = FixedWindowLimiter(0)
        for i in range(10):
            self.assertTrue(limiter.allow("k", now=float(i)))


if __name__ == "__main__":
    unittest.main()
