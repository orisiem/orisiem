"""Invariantes sintéticas da IaC cloud (Oracle/Hetzner) do lab ORI SIEM.

Sem conta, sem rede e sem tofu/ansible instalados: valida estaticamente os
arquivos de infra/ contra os princípios do lab (dashboard nunca público,
SSH só do operador, tetos FinOps, backup externo, observabilidade privada).
Complementa — não substitui — `tofu validate/plan` e
`ansible-playbook --check` na janela aprovada.
"""
from __future__ import annotations

import re
import subprocess
import tarfile
import tempfile
import unittest
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
INFRA = ROOT / "infra"


def read(rel: str) -> str:
    return (ROOT / rel).read_text(encoding="utf-8")


def load_yaml(rel: str):
    return yaml.safe_load(read(rel))


class CloudInitTest(unittest.TestCase):
    def setUp(self) -> None:
        self.raw = read("infra/cloud-init/user-data.yaml")
        self.doc = load_yaml("infra/cloud-init/user-data.yaml")

    def test_template_placeholders_present_and_no_hardcoded_example(self) -> None:
        # Regressão: chave/CIDR hardcoded divergiam das variáveis do tofu e
        # o oriops nascia sem acesso (lockout). Template é obrigatório.
        self.assertIn("${ssh_public_key}", self.raw)
        self.assertIn("${ssh_source_cidr}", self.raw)
        self.assertNotIn("AAAA_SUBSTITUIR", self.raw)
        self.assertNotIn("203.0.113", self.raw)

    def test_rendered_template_is_valid_cloud_config(self) -> None:
        rendered = self.raw.replace(
            "${ssh_public_key}",
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFakeKeyForSyntheticTestOnly1234567890 ori",
        ).replace("${ssh_source_cidr}", "198.51.100.7/32")
        doc = yaml.safe_load(rendered)
        self.assertEqual(doc["users"][0]["name"], "oriops")
        self.assertTrue(doc["users"][0]["lock_passwd"])
        self.assertFalse(doc["ssh_pwauth"])
        self.assertTrue(doc["disable_root"])
        runcmd = "\n".join(doc["runcmd"])
        self.assertIn("ufw allow from 198.51.100.7/32", runcmd)
        self.assertIn("ufw default deny incoming", runcmd)

    def test_sshd_hardening(self) -> None:
        sshd = next(
            f["content"]
            for f in self.doc["write_files"]
            if f["path"].endswith("99-ori-siem.conf")
        )
        for directive in (
            "PasswordAuthentication no",
            "PermitRootLogin no",
            "AllowUsers oriops",
            "MaxAuthTries 3",
        ):
            self.assertIn(directive, sshd)


class TerraformTest(unittest.TestCase):
    def setUp(self) -> None:
        self.oracle = read("infra/terraform/oracle/main.tf")
        self.oracle_vars = read("infra/terraform/oracle/variables.tf")
        self.hetzner = read("infra/terraform/hetzner/main.tf")
        self.hetzner_vars = read("infra/terraform/hetzner/variables.tf")

    def test_cloud_init_rendered_via_templatefile_both_providers(self) -> None:
        for main in (self.oracle, self.hetzner):
            self.assertIn("templatefile(", main)
            self.assertIn("ssh_public_key", main)
            self.assertIn("ssh_source_cidr", main)
            self.assertNotRegex(main, r'(?<!template)file\("\$\{path\.module\}/../../cloud-init')

    def test_no_open_ssh_ingress(self) -> None:
        # 0.0.0.0/0 só pode aparecer como destino de egress/rota, nunca
        # como origem de ingress.
        for main in (self.oracle, self.hetzner):
            self.assertNotRegex(main, r'source(_ips)?\s*=\s*\[?"0\.0\.0\.0/0"')
            self.assertIn("var.ssh_source_cidr", main)

    def test_ssh_cidr_validation_rejects_open_and_wide(self) -> None:
        for variables in (self.oracle_vars, self.hetzner_vars):
            self.assertIn("cidrhost(var.ssh_source_cidr", variables)
            self.assertIn("(2[4-9]|3[0-2])", variables)  # prefixo /24../32
            self.assertIn("SUBSTITUIR", variables)  # placeholder rejeitado

    def test_oracle_finops_caps(self) -> None:
        self.assertIn("var.ocpus <= 2", self.oracle_vars)
        self.assertIn("var.memory_in_gbs <= 12", self.oracle_vars)
        self.assertIn("var.boot_volume_gbs <= 100", self.oracle_vars)
        self.assertIn("VM.Standard.A1.Flex", self.oracle)

    def test_oracle_network_and_imds_hardening(self) -> None:
        self.assertIn("are_legacy_imds_endpoints_disabled = true", self.oracle)
        self.assertIn("is_pv_encryption_in_transit_enabled = true", self.oracle)
        # Egress "all" removido: só portas de bootstrap/operação.
        self.assertNotRegex(self.oracle, r'egress_security_rules \{\s*protocol\s*=\s*"all"')
        for port in ("443", "80", "53", "123"):
            self.assertIn(f"max = {port}", self.oracle)

    def test_hetzner_finops_allowlist_and_no_paid_backups(self) -> None:
        self.assertIn('contains(["cx22", "cx23"]', self.hetzner_vars)
        self.assertIn('contains(["nbg1", "fsn1", "hel1"]', self.hetzner_vars)
        self.assertIn("backups = false", self.hetzner)
        self.assertIn("ipv6_enabled = false", self.hetzner)

    def test_provider_major_pinned(self) -> None:
        self.assertIn('">= 5.0, < 7.0"', self.oracle)
        self.assertIn('">= 1.44, < 2.0"', self.hetzner)

    def test_no_secrets_or_real_ids_committed(self) -> None:
        for rel in (
            "infra/terraform/oracle/terraform.tfvars.example",
            "infra/terraform/hetzner/terraform.tfvars.example",
        ):
            example = read(rel)
            self.assertIn("SUBSTITUIR", example)
            self.assertNotRegex(example, r"ocid1\.[a-z]+\.oc1\.[a-z0-9-]+\.[a-z0-9]{20,}")
        self.assertNotIn("hcloud_token =", read("infra/terraform/hetzner/terraform.tfvars.example"))


class AnsibleTest(unittest.TestCase):
    def setUp(self) -> None:
        self.playbook = load_yaml("infra/ansible/playbook.yml")[0]
        self.raw = read("infra/ansible/playbook.yml")

    def test_pre_tasks_assert_against_lockout_and_false_green(self) -> None:
        asserts = self.playbook["pre_tasks"][0]["ansible.builtin.assert"]["that"]
        joined = "\n".join(asserts)
        self.assertIn("ssh_source_cidr is defined", joined)
        self.assertIn('ssh_source_cidr != "0.0.0.0/0"', joined)
        self.assertIn('ori_bind == "127.0.0.1"', joined)
        self.assertIn("ori_repo_url", joined)

    def test_collection_declared(self) -> None:
        req = load_yaml("infra/ansible/requirements.yml")
        names = [c["name"] for c in req["collections"]]
        self.assertIn("community.general", names)  # community.general.ufw

    def test_sshd_config_validated_before_write(self) -> None:
        self.assertIn('validate: "/usr/sbin/sshd -t -f %s"', self.raw)
        self.assertIn("AllowUsers oriops", self.raw)

    def test_ufw_rule_before_enable(self) -> None:
        names = [t["name"] for t in self.playbook["tasks"]]
        self.assertLess(names.index("UFW SSH somente operador"), names.index("UFW ativar"))

    def test_fail2ban_actually_enabled(self) -> None:
        self.assertIn("jail.local", self.raw)
        self.assertRegex(self.raw, r"loop: \[fail2ban, unattended-upgrades\]")


class ObservabilityTest(unittest.TestCase):
    def setUp(self) -> None:
        self.compose = load_yaml("infra/observability/compose.observability.yml")
        self.prom = load_yaml("infra/observability/prometheus.yml")

    def test_all_ports_loopback_only(self) -> None:
        for name, svc in self.compose["services"].items():
            for port in svc.get("ports", []):
                self.assertTrue(
                    str(port).startswith("127.0.0.1:"),
                    f"{name} expõe porta pública: {port}",
                )

    def test_no_broken_dashboard_scrape(self) -> None:
        # Regressão: scrape de host.docker.internal:8080/ nunca funcionaria
        # (dashboard estático preso ao loopback do host).
        targets = [
            t
            for job in self.prom["scrape_configs"]
            for sc in job["static_configs"]
            for t in sc["targets"]
        ]
        self.assertEqual(targets, ["node-exporter:9100"])
        self.assertIn("/etc/prometheus/alerts.yml", self.prom["rule_files"])

    def test_alert_rules_present(self) -> None:
        alerts = load_yaml("infra/observability/alerts.yml")
        names = {r["alert"] for g in alerts["groups"] for r in g["rules"]}
        self.assertTrue({"NodeExporterDown", "DiscoQuaseCheio", "MemoriaAlta"} <= names)

    def test_grafana_hardening_and_datasource(self) -> None:
        env = self.compose["services"]["grafana"]["environment"]
        self.assertEqual(env["GF_USERS_ALLOW_SIGN_UP"], "false")
        self.assertEqual(env["GF_AUTH_ANONYMOUS_ENABLED"], "false")
        ds = load_yaml("infra/observability/grafana-provisioning/datasources/prometheus.yml")
        self.assertEqual(ds["datasources"][0]["url"], "http://prometheus:9090")

    def test_prometheus_disk_cap(self) -> None:
        cmd = " ".join(self.compose["services"]["prometheus"]["command"])
        self.assertIn("retention.size=512MB", cmd)
        self.assertIn("retention.time=7d", cmd)


class ScriptsTest(unittest.TestCase):
    def test_scripts_syntax_and_executable(self) -> None:
        for rel in ("infra/scripts/smoke-test.sh", "infra/scripts/backup-lab.sh"):
            path = ROOT / rel
            self.assertTrue(path.stat().st_mode & 0o111, f"{rel} não executável")
            subprocess.run(["bash", "-n", str(path)], check=True)

    def test_smoke_fails_on_public_listeners(self) -> None:
        smoke = read("infra/scripts/smoke-test.sh")
        self.assertIn("nenhum listener público além do SSH", smoke)
        self.assertIn("SMOKE FALHOU", smoke)
        self.assertIn("--local", smoke)

    def test_backup_dry_run_and_verify_synthetic(self) -> None:
        script = str(INFRA / "scripts/backup-lab.sh")
        out = subprocess.run(
            [script, "--dry-run", "203.0.113.20"], capture_output=True, text=True, check=True
        )
        self.assertIn("[dry-run]", out.stdout)
        # Backup sintético mínimo no formato do install.sh + checksum.
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            for rel in ("etc/ori-siem/ori-siem.env", "var/lib/ori-siem/dados.txt"):
                f = base / rel
                f.parent.mkdir(parents=True, exist_ok=True)
                f.write_text("sintetico\n", encoding="utf-8")
            archive = base / "ori-siem-manual-20261225T000000Z.tar.gz"
            with tarfile.open(archive, "w:gz") as tar:
                tar.add(base / "etc", arcname="etc")
                tar.add(base / "var", arcname="var")
            subprocess.run(
                ["bash", "-c", f"cd {tmp} && sha256sum {archive.name} > {archive.name}.sha256"],
                check=True,
            )
            out = subprocess.run(
                [script, "--verify", str(archive)], capture_output=True, text=True, check=True
            )
            self.assertIn("Backup íntegro", out.stdout)
            # Corromper o arquivo deve fazer a verificação falhar.
            with archive.open("ab") as fh:
                fh.write(b"corrompido")
            bad = subprocess.run([script, "--verify", str(archive)], capture_output=True, text=True)
            self.assertNotEqual(bad.returncode, 0)


class GitignoreTest(unittest.TestCase):
    def test_iac_secrets_ignored_lockfile_not(self) -> None:
        gitignore = read(".gitignore")
        for pattern in ("*.tfvars", "*.tfstate", "*.tfplan", ".terraform/",
                        "grafana_admin_password.txt", "infra/ansible/inventory.ini",
                        "ori-siem-*.tar.gz"):
            self.assertIn(pattern, gitignore)
        self.assertNotRegex(gitignore, r"(?m)^\.terraform\.lock\.hcl$")


if __name__ == "__main__":
    unittest.main()
