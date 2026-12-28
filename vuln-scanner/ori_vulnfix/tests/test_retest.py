"""Testes do re-teste: nada e fechado por declaracao."""
import tempfile
import unittest

from ori_vulnfix.models import iso, new_id
from ori_vulnfix.retest import RetestError, RetestService
from tests.fixtures import NOW, TENANT, make_store


class RetestTests(unittest.TestCase):
    def setUp(self):
        self.store = make_store(tempfile.mkdtemp())
        self.calls = []

        def updater(tenant_id, finding_id, status, detail):
            self.calls.append((finding_id, status, dict(detail or {})))
            return True

        self.service = RetestService(self.store, clock=lambda: NOW,
                                     finding_updater=updater)

    def tearDown(self):
        self.store.close()

    def _plan(self, status="executado", finding_ids=("f1", "f2")):
        doc = {"id": new_id("pln"), "tenant_id": TENANT, "title": "plano",
               "finding_ids": list(finding_ids), "steps": [], "status": status,
               "created_by": "ops", "created_at": iso(NOW), "window": None,
               "digest": "", "approvals": [], "risk": {}, "notes": ""}
        self.store.put(TENANT, "plan", doc, doc["id"])
        return doc["id"]

    def test_requires_executed_plan(self):
        plan_id = self._plan(status="aprovado")
        with self.assertRaises(RetestError):
            self.service.schedule(TENANT, plan_id, "ops")
        with self.assertRaises(RetestError):
            self.service.register_result(TENANT, plan_id, "scan_1", [], "ops")

    def test_schedule_alone_does_not_resolve(self):
        plan_id = self._plan()
        record = self.service.schedule(TENANT, plan_id, "ops",
                                       note="aguardando nova varredura", now=NOW)
        self.assertEqual(record["status"], "agendado")
        self.assertFalse(record["confirmed"])
        plan = self.store.get(TENANT, "plan", plan_id)
        self.assertEqual(plan["status"], "executado")
        self.assertEqual(self.calls, [])

    def test_absent_finding_confirms_and_resolves(self):
        plan_id = self._plan()
        record = self.service.register_result(TENANT, plan_id, "scan_99", [],
                                              "ops", now=NOW)
        self.assertTrue(record["confirmed"])
        self.assertEqual(record["status"], "confirmado")
        self.assertEqual(record["resolved"], ["f1", "f2"])
        self.assertEqual(record["reopened"], [])
        self.assertEqual(record["scan_id"], "scan_99")
        self.assertEqual(record["at"], iso(NOW))
        self.assertEqual(record["findings"][0]["status"], "ausente")
        plan = self.store.get(TENANT, "plan", plan_id)
        self.assertEqual(plan["status"], "verificado")
        self.assertEqual(plan["verified_at"], iso(NOW))
        self.assertEqual([c[1] for c in self.calls], ["resolvido", "resolvido"])

    def test_present_finding_reopens_with_reason(self):
        plan_id = self._plan()
        findings = [{"id": "f1", "fingerprint": "fp_abc", "host": "10.0.0.5",
                     "severity": "high"}]
        record = self.service.register_result(TENANT, plan_id, "scan_100",
                                              findings, "ops", now=NOW)
        self.assertFalse(record["confirmed"])
        self.assertEqual(record["status"], "reaberto")
        self.assertEqual(record["reopened"], ["f1"])
        self.assertEqual(record["resolved"], ["f2"])
        detail = {f["finding_id"]: f for f in record["findings"]}
        self.assertEqual(detail["f1"]["fingerprint"], "fp_abc")
        self.assertEqual(detail["f1"]["status"], "presente")
        calls = {c[0]: c for c in self.calls}
        self.assertEqual(calls["f1"][1], "aberto")
        self.assertEqual(calls["f1"][2]["motivo"], "reaberto_por_reteste")
        plan = self.store.get(TENANT, "plan", plan_id)
        self.assertEqual(plan["status"], "parcial")

    def test_requires_scan_id(self):
        plan_id = self._plan()
        with self.assertRaises(RetestError):
            self.service.register_result(TENANT, plan_id, "", [], "ops")

    def test_empty_plan_is_not_confirmed(self):
        plan_id = self._plan(finding_ids=())
        record = self.service.register_result(TENANT, plan_id, "scan_x", [],
                                              "ops", now=NOW)
        self.assertFalse(record["confirmed"])

    def test_audit_records_retest_and_reopen(self):
        plan_id = self._plan()
        findings = [{"id": "f1", "fingerprint": "fp_abc"}]
        self.service.register_result(TENANT, plan_id, "scan_101", findings,
                                     "ops", now=NOW)
        actions = [r["action"] for r in self.store.audit_rows(tenant_id=TENANT, limit=100)]
        self.assertIn("reteste.registrado", actions)
        self.assertIn("reteste.reaberto", actions)
        self.assertTrue(self.store.audit_verify()[0])


if __name__ == "__main__":
    unittest.main()