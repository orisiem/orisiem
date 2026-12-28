# tests/test_lifecycle_audit.py
import datetime as dt
import os
import tempfile
import unittest

from ori_vulnscan import audit as A
from ori_vulnscan.findings import FindingError, FindingService, fingerprint
from ori_vulnscan.models import UTC
from ori_vulnscan.store import Store

FIXED = dt.datetime(2026, 12, 27, 12, 0, tzinfo=UTC)


def draft(host="10.0.0.5", port=22, cves=None, severity="high"):
    cves = cves or []
    return {
        "fingerprint": fingerprint(host, port, "ORI-VER-VERSAO-VULNERAVEL", cves),
        "check_id": "ORI-VER-VERSAO-VULNERAVEL", "title": "achado de teste",
        "family": "versao", "severity": severity, "host": host, "port": port,
        "service": "ssh", "evidence": {"x": 1}, "cves": cves,
        "remediation": "atualize", "references": [], "cvss": 8.1, "epss": 0.7,
        "kev": True, "ssvc": "Act", "priority_score": 88.0, "priority_tier": "P0",
    }


class LifecycleTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.store = Store(os.path.join(self.tmp, "t.db"))
        self.audit = A.AuditLog(self.store)
        self.service = FindingService(self.store, self.audit, clock=lambda: FIXED)

    def tearDown(self):
        self.store.close()

    def test_open_and_dedupe(self):
        fid, outcome = self.service.upsert("ten_1", draft(), "scan_1", "cli")
        self.assertEqual(outcome, "novo")
        fid2, outcome2 = self.service.upsert("ten_1", draft(), "scan_2", "cli")
        self.assertEqual(fid, fid2)
        self.assertEqual(outcome2, "atualizado")
        self.assertEqual(len(self.service.list("ten_1")), 1)

    def test_regression_reopens(self):
        fid, _ = self.service.upsert("ten_1", draft(), "scan_1", "cli")
        self.service.transition("ten_1", fid, "em_correcao", "analista")
        self.service.transition("ten_1", fid, "re_teste", "analista")
        self.service.transition("ten_1", fid, "resolvido", "analista")
        _, outcome = self.service.upsert("ten_1", draft(), "scan_2", "cli")
        self.assertEqual(outcome, "regressao")
        self.assertEqual(self.store.get("ten_1", "finding", fid)["status"], "aberto")

    def test_invalid_transition(self):
        fid, _ = self.service.upsert("ten_1", draft(), "scan_1", "cli")
        with self.assertRaises(FindingError):
            self.service.transition("ten_1", fid, "re_teste", "a")
            self.service.transition("ten_1", fid, "aberto", "a")
            self.service.transition("ten_1", fid, "aceito", "a")  # justificativa ausente

    def test_accept_requires_justification(self):
        fid, _ = self.service.upsert("ten_1", draft(), "scan_1", "cli")
        with self.assertRaises(FindingError):
            self.service.transition("ten_1", fid, "aceito", "analista", justification="ops")
        finding = self.service.transition("ten_1", fid, "aceito", "analista",
                                          justification="ativo sera desligado em janeiro")
        self.assertEqual(finding["status"], "aceito")

    def test_sla_by_severity(self):
        fid, _ = self.service.upsert("ten_1", draft(severity="critical"), "scan_1", "cli")
        finding = self.store.get("ten_1", "finding", fid)
        self.assertEqual(finding["sla_due"], "2027-01-03T12:00:00+00:00")  # +7 dias

    def test_retest_resolution(self):
        fid, _ = self.service.upsert("ten_1", draft(), "scan_1", "cli")
        self.service.transition("ten_1", fid, "re_teste", "analista")
        cache = self.service.index("ten_1")
        resolved = self.service.auto_resolve_retested("ten_1", "scan_2", set(), "cli", cache)
        self.assertEqual(resolved, [fid])
        self.assertEqual(self.store.get("ten_1", "finding", fid)["status"], "resolvido")

    def test_sla_overdue(self):
        self.service.upsert("ten_1", draft(severity="critical"), "scan_1", "cli")
        future = FIXED + dt.timedelta(days=30)
        late = FindingService(self.store, self.audit, clock=lambda: future)
        self.assertEqual(len(late.sla_overdue("ten_1")), 1)

    def test_tenant_isolation(self):
        self.service.upsert("ten_1", draft(), "scan_1", "cli")
        self.assertEqual(self.service.list("ten_2"), [])


class AuditChainTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.store = Store(os.path.join(self.tmp, "a.db"))
        self.audit = A.AuditLog(self.store)

    def tearDown(self):
        self.store.close()

    def test_chain_valid_and_tamper_detected(self):
        for index in range(5):
            self.audit.record(action=A.A_SCAN_START, actor="cli", tenant_id="ten_1",
                              subject=f"scan_{index}", detail={"n": index})
        ok, total, bad = self.store.audit_verify()
        self.assertTrue(ok)
        self.assertEqual(total, 5)
        self.store.conn.execute("UPDATE audit SET detail='{}' WHERE seq=3")
        self.store.conn.commit()
        ok, total, bad = self.store.audit_verify()
        self.assertFalse(ok)
        self.assertEqual(bad, 3)


if __name__ == "__main__":
    unittest.main()