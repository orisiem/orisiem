# tests/test_executor.py
import os
import tempfile
import unittest

from ori_discover import __version__
from ori_discover.audit import AuditLogger
from ori_discover.executor import (ENV_ALLOW_REAL, ApprovalError, DeploymentError,
                                   DeploymentExecutor, SignatureError)
from ori_discover.models import Asset, Service
from ori_discover.planner import (METHOD_AGENT_SSH, METHOD_AGENT_WINRM, DeploymentPlanner)
from ori_discover.signing import ENV_MANIFEST_KEY
from tests.fakes import make_config, write_signed_manifest

KEY = "chave-de-teste-do-manifesto"
SEGREDO_WINRM = "SEGREDO-WINRM-NAO-DEVE-VAZAR"
SEGREDO_REDE = "SEGREDO-REDE-NAO-DEVE-VAZAR"


class ExecutorTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = self.tmp.name
        self.config = make_config(self.dir)
        with open(self.config.known_hosts, "w", encoding="utf-8") as fh:
            fh.write("10.10.0.1 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIficticio\n")
        self.key_file = os.path.join(self.dir, "id_deploy")
        with open(self.key_file, "w", encoding="utf-8") as fh:
            fh.write("chave-ficticia-de-teste")
        write_signed_manifest(self.config.installer_dir, KEY, version=__version__)
        self.env = {
            "ORI_AGENT_DEPLOY_SSH_KEY_PATH": self.key_file,
            "ORI_AGENT_DEPLOY_SSH_ACCOUNT": "ori-deploy",
            "ORI_AGENT_DEPLOY_WINRM": SEGREDO_WINRM,
            "ORI_AGENT_DEPLOY_NETWORK": SEGREDO_REDE,
            ENV_ALLOW_REAL: "1",
            ENV_MANIFEST_KEY: KEY,
        }
        self.audit = AuditLogger(self.config.audit_path, tenant_id="tenant-teste", actor="teste")
        self.assets = [
            Asset(ip="10.10.0.1", tenant_id="tenant-teste", hostname="srv01",
                  os_family="linux", os_confidence=0.8, services=[Service(port=22)]),
            Asset(ip="10.10.0.2", tenant_id="tenant-teste", hostname="est01",
                  os_family="windows", os_confidence=0.8, services=[Service(port=5985)]),
            Asset(ip="10.10.0.3", tenant_id="tenant-teste", hostname="sw01",
                  os_family="network", os_confidence=0.6, services=[Service(port=161)]),
        ]
        self.plan = DeploymentPlanner(self.config, agent_version=__version__).plan(self.assets)
        self.calls = []

        def runner(argv, timeout=180):
            self.calls.append(list(argv))
            return 0, "instalado", ""
        self.executor = DeploymentExecutor(self.config, self.audit, env=self.env, runner=runner)

    def tearDown(self):
        self.tmp.cleanup()

    def test_dry_run_nao_executa_nada(self):
        report = self.executor.apply(self.plan, self.plan.approval_token())
        self.assertFalse(report.committed)
        self.assertEqual(self.calls, [])
        self.assertEqual(report.summary(), {"dry_run": 3})

    def test_token_invalido_recusado(self):
        with self.assertRaises(ApprovalError):
            self.executor.apply(self.plan, "0" * 64)
        self.assertEqual(self.calls, [])
        with open(self.config.audit_path, encoding="utf-8") as fh:
            self.assertIn("deploy.approval_denied", fh.read())

    def test_commit_sem_trava_de_ambiente_recusado(self):
        env = dict(self.env)
        env.pop(ENV_ALLOW_REAL)
        executor = DeploymentExecutor(self.config, self.audit, env=env, runner=lambda argv, t=180: (0, "", ""))
        with self.assertRaises(DeploymentError):
            executor.apply(self.plan, self.plan.approval_token(), commit=True)
        self.assertEqual(self.calls, [])

    def test_commit_executa_comandos_permitidos(self):
        report = self.executor.apply(self.plan, self.plan.approval_token(), commit=True)
        self.assertTrue(report.committed)
        self.assertEqual(report.summary(), {"installed": 3})
        self.assertEqual(len(self.calls), 3)
        primeiros = [argv[0] for argv in self.calls]
        self.assertEqual(primeiros, ["ssh", "ori-agent-deploy-winrm", "ori-agentless-collector"])
        ssh_argv = self.calls[0]
        self.assertIn("BatchMode=yes", ssh_argv)
        self.assertIn("StrictHostKeyChecking=yes", ssh_argv)
        self.assertIn("/usr/lib/ori/ori-agent-installer", ssh_argv)
        joined = " ".join(" ".join(argv) for argv in self.calls)
        self.assertNotIn(SEGREDO_WINRM, joined)
        self.assertNotIn(SEGREDO_REDE, joined)

    def test_assinatura_invalida_recusada(self):
        write_signed_manifest(self.config.installer_dir, "outra-chave", version=__version__)
        executor = DeploymentExecutor(self.config, self.audit, env=self.env,
                                      runner=lambda argv, t=180: (0, "", ""))
        with self.assertRaises(SignatureError):
            executor.apply(self.plan, self.plan.approval_token(), commit=True)

    def test_credencial_ausente_falha_com_registro(self):
        env = dict(self.env)
        env.pop("ORI_AGENT_DEPLOY_SSH_KEY_PATH")
        executor = DeploymentExecutor(self.config, self.audit, env=env,
                                      runner=lambda argv, t=180: (0, "", ""))
        report = executor.apply(self.plan, self.plan.approval_token(), commit=True)
        outcomes = {outcome.ip: outcome for outcome in report.outcomes}
        self.assertEqual(outcomes["10.10.0.1"].status, "failed")
        self.assertIn("chave SSH ausente", outcomes["10.10.0.1"].detail)
        self.assertEqual(outcomes["10.10.0.2"].status, "installed")

    def test_artefato_adulterado_recusado(self):
        for channel in ("linux-x86_64",):
            path = os.path.join(self.config.installer_dir, channel,
                                f"ori-agent-{__version__}-{channel}.pkg")
            with open(path, "ab") as fh:
                fh.write(b"adulterado")
        executor = DeploymentExecutor(self.config, self.audit, env=self.env,
                                      runner=lambda argv, t=180: (0, "", ""))
        report = executor.apply(self.plan, self.plan.approval_token(), commit=True)
        outcomes = {outcome.ip: outcome for outcome in report.outcomes}
        self.assertEqual(outcomes["10.10.0.1"].status, "failed")
        self.assertIn("digest do artefato diverge", outcomes["10.10.0.1"].detail)


if __name__ == "__main__":
    unittest.main()