# tests/test_engine.py
import os
import tempfile
import time
import unittest

from ori_vulnscan.engine import ScanEngine
from ori_vulnscan.intel import IntelStore
from ori_vulnscan.models import Policy, Target, new_id
from ori_vulnscan.ratelimit import TokenBucket
from ori_vulnscan.store import Store
from tests.fakes import FakeTransport, expired_self_signed, http

DATA = os.path.join(os.path.dirname(__file__), "..", "data", "intel")


class EngineTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.store = Store(os.path.join(self.tmp, "e.db"))
        self.tenant = new_id("ten")
        self.policy_id = new_id("pol")
        self.store.put(self.tenant, "policy", {
            "id": self.policy_id, "tenant_id": self.tenant, "name": "teste",
            "authorized_networks": ["10.0.0.0/24"], "exclusions": ["10.0.0.9"],
            "ports": [22, 23, 443], "scan_window": None,
            "intensity": {"max_hosts": 4, "port_rate": 50, "burst": 10,
                          "timeout_s": 0.01},
            "credentialed": False, "credential_ref": None,
            "allow_http_probe": True, "allow_tls_probe": True,
            "allow_snmp_probe": False,
        }, self.policy_id)
        self.store.put(self.tenant, "target", {
            "id": new_id("tgt"), "tenant_id": self.tenant, "value": "10.0.0.5",
            "authorized": True, "authorization_ref": "CHG-2026-001",
            "asset_id": "AST-001", "criticality": "high", "exposure": "internet",
            "enabled": True,
        })
        self.transport = FakeTransport({
            ("10.0.0.5", 22): {"banner": "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.6"},
            ("10.0.0.5", 23): {"banner": ""},
            ("10.0.0.5", 443): {"banner": "", "tls": expired_self_signed(),
                                "http": http("nginx/1.18.0"),
                                "legacy": ["TLSv1"]},
            ("10.0.0.5", 445): {"banner": ""},   # fora da lista de portas da politica
        })
        self.engine = ScanEngine(self.store, transport=self.transport,
                                 intel=IntelStore(DATA),
                                 sleeper=lambda _s: None,
                                 monotonic=lambda: time.monotonic())

    def tearDown(self):
        self.store.close()

    def test_full_scan(self):
        result = self.engine.run(self.tenant, self.policy_id, actor="teste")
        self.assertEqual(result.status, "concluida")
        self.assertEqual(result.hosts, ["10.0.0.5"])
        findings = self.engine.findings.list(self.tenant)
        checks = {f["check_id"] for f in findings}
        self.assertIn("ORI-VER-VERSAO-VULNERAVEL", checks)
        self.assertIn("ORI-TLS-CERT-EXPIRADO", checks)
        self.assertIn("ORI-CFG-PORTA-EXPOSTA", checks)
        # porta 445 nao esta na politica: nenhum achado dela
        self.assertFalse(any(f["port"] == 445 for f in findings))

    def test_priority_uses_kev(self):
        self.engine.run(self.tenant, self.policy_id, actor="teste")
        findings = self.engine.findings.list(self.tenant)
        regresshion = [f for f in findings if "CVE-2024-6387" in f["cves"]]
        self.assertTrue(regresshion)
        self.assertTrue(regresshion[0]["kev"])
        self.assertEqual(regresshion[0]["priority_tier"], "P0")
        self.assertEqual(regresshion[0]["asset_id"], "AST-001")

    def test_dedupe_across_families(self):
        self.engine.run(self.tenant, self.policy_id, actor="teste")
        first = len(self.engine.findings.list(self.tenant))
        self.engine.run(self.tenant, self.policy_id, actor="teste")
        self.assertEqual(len(self.engine.findings.list(self.tenant)), first)

    def test_unauthorized_target_blocked(self):
        self.store.put(self.tenant, "target", {
            "id": new_id("tgt"), "tenant_id": self.tenant, "value": "192.168.0.10",
            "authorized": True, "authorization_ref": "CHG-2", "enabled": True,
        })
        from ori_vulnscan.policy import PolicyViolation
        with self.assertRaises(PolicyViolation):
            self.engine.run(self.tenant, self.policy_id, actor="teste")

    def test_dry_run_does_not_touch_network(self):
        result = self.engine.run(self.tenant, self.policy_id, actor="teste", dry_run=True)
        self.assertEqual(result.status, "simulacao")
        self.assertEqual(self.engine.findings.list(self.tenant), [])

    def test_outside_window_blocked(self):
        policy = self.engine.store.get(self.tenant, "policy", self.policy_id)
        policy["scan_window"] = {"start": "03:00", "end": "03:01", "weekdays": [0],
                                 "tz": "UTC"}
        self.engine.store.put(self.tenant, "policy", policy, self.policy_id)
        from ori_vulnscan.policy import PolicyViolation
        with self.assertRaises(PolicyViolation):
            self.engine.run(self.tenant, self.policy_id, actor="teste")

    def test_audit_chain_intact(self):
        self.engine.run(self.tenant, self.policy_id, actor="teste")
        ok, total, bad = self.store.audit_verify()
        self.assertTrue(ok)
        self.assertGreater(total, 3)


class RateLimitTests(unittest.TestCase):
    def test_bucket_limits_rate(self):
        clock = {"t": 0.0}
        slept = []

        def fake_sleep(seconds):
            slept.append(seconds)
            clock["t"] += seconds

        bucket = TokenBucket(rate=10.0, burst=2, clock=lambda: clock["t"],
                             sleep=fake_sleep)
        bucket.acquire()
        bucket.acquire()
        bucket.acquire()          # terceiro exige espera
        self.assertEqual(len(slept), 1)
        self.assertAlmostEqual(slept[0], 0.1, places=3)


if __name__ == "__main__":
    unittest.main()