"""Supply chain/licenças: trava as correções da auditoria 2026-12-25.

Sem rede: lê apenas arquivos do repositório e o SBOM gerado localmente.
"""
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def read(rel):
    return (ROOT / rel).read_text(encoding="utf-8")


class TestSupplyChain(unittest.TestCase):
    def test_dependabot_cobre_ecossistemas(self):
        text = read(".github/dependabot.yml")
        for eco in ("github-actions", "pip", "docker", "terraform"):
            self.assertIn(f'package-ecosystem: "{eco}"', text)
        for directory in ("/automations/n8n", "/infra/terraform/oracle",
                          "/infra/terraform/hetzner"):
            self.assertIn(directory, text)

    def test_codeql_python_e_javascript(self):
        text = read(".github/workflows/codeql.yml")
        self.assertIn("github/codeql-action/init@", text)
        self.assertIn("python", text)
        self.assertIn("javascript-typescript", text)
        self.assertIn("security-events: write", text)

    def test_sem_imagem_latest(self):
        for rel in ("Dockerfile", "docker-compose.yml",
                    "automations/n8n/docker-compose.yml",
                    "infra/observability/compose.observability.yml"):
            for line in read(rel).splitlines():
                stripped = line.strip()
                if stripped.startswith(("image:", "FROM ")):
                    self.assertNotIn(":latest", stripped, f"{rel}: {stripped}")

    def test_notice_atribuicoes(self):
        text = read("NOTICE")
        for trecho in ("PyYAML", "MIT", "Sustainable Use License",
                       "AGPL-3.0", "MITRE", "NVD API"):
            self.assertIn(trecho, text)

    def test_matriz_e_feeds_restritos(self):
        matriz = read("docs/supply-chain-licencas.md")
        for trecho in ("Sustainable Use", "AGPL-3.0", "CC0", "CC-BY-4.0",
                       "DRL-1.1", "Spamhaus"):
            self.assertIn(trecho, matriz)
        feeds = read("docs/feeds-cti-vulnerabilidades.md")
        # abuse.ch comercialmente restrito não pode voltar ao P0 aberto
        p0 = feeds.split("### P0")[1].split("### P1")[0]
        self.assertNotIn("ThreatFox", p0)
        self.assertNotIn("AbuseIPDB", p0)
        self.assertIn("não comercial", feeds)

    def test_sbom_cyclonedx_com_licenca(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "sbom.cdx.json"
            subprocess.run(
                [sys.executable, str(ROOT / "scripts/generate_sbom.py"),
                 "--output", str(out)],
                check=True, capture_output=True, text=True)
            sbom = json.loads(out.read_text(encoding="utf-8"))
        self.assertEqual(sbom["bomFormat"], "CycloneDX")
        self.assertEqual(sbom["metadata"]["component"]["licenses"],
                         [{"license": {"id": "Apache-2.0"}}])
        pyyaml = [c for c in sbom["components"]
                  if c["name"].lower() == "pyyaml"]
        self.assertEqual(len(pyyaml), 1)
        self.assertEqual(pyyaml[0]["licenses"],
                         [{"license": {"id": "MIT"}}])


if __name__ == "__main__":
    unittest.main()
