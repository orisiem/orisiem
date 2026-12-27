"""DevOps/CI/release: gates, versão única, Docker/compose, SBOM.

Estes testes rodam nos dois CIs e travam regressões de hardening:
imagem :latest, container root, porta exposta, workflow sem
permissions, dependência não declarada e versão divergente.
"""
from __future__ import annotations

import json
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))


def load_yaml(rel: str):
    import yaml

    return yaml.safe_load((ROOT / rel).read_text(encoding="utf-8"))


class TestVersaoEDependencias(unittest.TestCase):
    def test_versao_unica_semver(self) -> None:
        import siem_soar

        self.assertRegex(siem_soar.__version__, r"^\d+\.\d+\.\d+$")
        pyproject = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
        self.assertIn('version = { attr = "siem_soar.__version__" }', pyproject)
        self.assertNotRegex(pyproject, r'(?m)^version = "')

    def test_dependencias_declaradas_em_sincronia(self) -> None:
        req = (ROOT / "requirements.txt").read_text(encoding="utf-8")
        self.assertIn("PyYAML", req)
        self.assertIn("PyYAML", (ROOT / "pyproject.toml").read_text(encoding="utf-8"))
        dev = (ROOT / "requirements-dev.txt").read_text(encoding="utf-8")
        self.assertIn("pip-audit", dev)
        self.assertIn("build", dev)


class TestGatesESbom(unittest.TestCase):
    def test_check_gates_passa(self) -> None:
        result = subprocess.run(
            [sys.executable, "scripts/check_gates.py"], cwd=ROOT,
            capture_output=True, text=True, timeout=120)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("GATES OK", result.stdout)

    def test_check_gates_rejeita_tag_divergente(self) -> None:
        result = subprocess.run(
            [sys.executable, "scripts/check_gates.py", "--release-tag", "v9.9.9"],
            cwd=ROOT, capture_output=True, text=True, timeout=120)
        self.assertEqual(result.returncode, 1)

    def test_sbom_cyclonedx_deterministico(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            outputs = []
            for name in ("a.json", "b.json"):
                subprocess.run(
                    [sys.executable, "scripts/generate_sbom.py",
                     "--output", f"{tmp}/{name}"],
                    cwd=ROOT, check=True, capture_output=True, text=True, timeout=60)
                outputs.append(Path(tmp, name).read_text(encoding="utf-8"))
            self.assertEqual(outputs[0], outputs[1])
            sbom = json.loads(outputs[0])
            self.assertEqual(sbom["bomFormat"], "CycloneDX")
            self.assertEqual(sbom["specVersion"], "1.5")
            names = {c["name"].lower() for c in sbom["components"]}
            self.assertIn("pyyaml", names)

    def test_checksums_verificaveis(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            artifact = Path(tmp, "artefato.txt")
            artifact.write_text("ori-siem\n", encoding="utf-8")
            subprocess.run(
                [sys.executable, "scripts/make_checksums.py", str(artifact),
                 "--output", f"{tmp}/SHA256SUMS"],
                cwd=ROOT, check=True, capture_output=True, text=True, timeout=60)
            result = subprocess.run(["sha256sum", "-c", "SHA256SUMS"], cwd=tmp,
                                    capture_output=True, text=True, timeout=60)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)


class TestDockerECompose(unittest.TestCase):
    def test_dockerfile_nao_root_e_fixado(self) -> None:
        text = (ROOT / "Dockerfile").read_text(encoding="utf-8")
        self.assertNotIn(":latest", text)
        self.assertIn("USER 10001:10001", text)
        self.assertIn("HEALTHCHECK", text)
        self.assertTrue((ROOT / ".dockerignore").exists())

    def test_composes_endurecidos(self) -> None:
        for rel in ("docker-compose.yml", "automations/n8n/docker-compose.yml",
                    "infra/observability/compose.observability.yml"):
            services = load_yaml(rel)["services"]
            for name, svc in services.items():
                with self.subTest(arquivo=rel, servico=name):
                    self.assertNotIn(":latest", str(svc.get("image", "")))
                    self.assertIn("ALL", svc.get("cap_drop") or [])
                    self.assertTrue(any("no-new-privileges" in str(s)
                                        for s in svc.get("security_opt") or []))
                    self.assertTrue(svc.get("mem_limit"))
                    self.assertTrue(svc.get("pids_limit"))
                    for port in svc.get("ports") or []:
                        self.assertTrue(str(port).startswith("127.0.0.1:"), port)


class TestPipelines(unittest.TestCase):
    def test_workflows_github(self) -> None:
        for name in ("ci.yml", "codeql.yml", "release.yml"):
            text = (ROOT / ".github/workflows" / name).read_text(encoding="utf-8")
            with self.subTest(workflow=name):
                self.assertIn("permissions:", text)
                self.assertNotIn("pull_request_target", text)
                for uses in re.findall(r"uses:\s*(\S+)", text):
                    self.assertRegex(uses, r"@(v\d+|[0-9a-f]{40})$")
        release = (ROOT / ".github/workflows/release.yml").read_text(encoding="utf-8")
        self.assertIn("cosign sign-blob", release)
        self.assertIn("sbom.cdx.json", release)
        self.assertIn("SHA256SUMS", release)
        # Publicação só em tag; dispatch é ensaio.
        self.assertIn("if: startsWith(github.ref, 'refs/tags/')", release)

    def test_gitlab_espelha_gates(self) -> None:
        data = load_yaml(".gitlab-ci.yml")
        for stage in ("validate", "test", "dashboard", "installer", "package"):
            self.assertIn(stage, data["stages"])
        text = (ROOT / ".gitlab-ci.yml").read_text(encoding="utf-8")
        self.assertIn("check_gates.py", text)
        self.assertIn("pip_audit", text)
        self.assertNotIn("allow_failure: true", text)
        self.assertIn("when: manual", text)  # release nunca automática

    def test_dependabot_cobre_pip_docker_actions(self) -> None:
        dep = load_yaml(".github/dependabot.yml")
        ecosystems = {u["package-ecosystem"] for u in dep["updates"]}
        self.assertTrue({"pip", "docker", "github-actions"} <= ecosystems)

    def test_scripts_locais_executaveis(self) -> None:
        for rel in ("scripts/ci_local.sh", "scripts/verify_release.sh",
                    "scripts/check_gates.py", "scripts/generate_sbom.py"):
            self.assertTrue((ROOT / rel).exists(), rel)


if __name__ == "__main__":
    unittest.main()
