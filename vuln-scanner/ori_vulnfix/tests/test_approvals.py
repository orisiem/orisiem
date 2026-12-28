"""Testes da aprovacao humana: papel, separacao, digest, expiracao, auditoria."""
import datetime as dt
import tempfile
import unittest

from ori_vulnfix.agent import FakeOriAgent
from ori_vulnfix.approvals import ApprovalError, ApprovalService
from ori_vulnfix.executor import ExecutorError, RemediationExecutor
from ori_vulnfix.models import PlanStatus, UTC, iso
from ori_vulnfix.rbac import AccessDenied
from tests.fixtures import (NOW, TENANT, build_plan, finding_dict, host_doc,
                            make_resolver, make_store, seed_hosts)


class ApprovalTests(unittest.TestCase):
    def setUp(self):
        self.store = make_store(tempfile.mkdtemp())
        self.host = host_doc("10.0.0.5")
        seed_hosts(self.store, [self.host])
        self.plan = build_plan(self.store, [finding_dict()], [self.host],
                               resolver=make_resolver(), actor="ops")
        self.plan_id = self.plan["id"]
        self.service = ApprovalService(self.store)

    def tearDown(self):
        self.store.close()

    def test_role_required_to_approve(self):
        with self.assertRaises(AccessDenied):
            self.service.approve(TENANT, self.plan_id, "apr", role="operator", now=NOW)
        with self.assertRaises(AccessDenied):
            self.service.approve(TENANT, self.plan_id, "apr", role="viewer", now=NOW)
        actions = [r["action"] for r in self.store.audit_rows(tenant_id=TENANT)]
        self.assertIn("acesso.negado", actions)

    def test_separation_of_duties(self):
        with self.assertRaises(ApprovalError):
            self.service.approve(TENANT, self.plan_id, "ops", role="approver", now=NOW)
        with self.assertRaises(ApprovalError):
            self.service.reject(TENANT, self.plan_id, "ops", role="approver",
                                reason="motivo suficientemente longo", now=NOW)

    def test_approve_sets_status_and_digest(self):
        record = self.service.approve(TENANT, self.plan_id, "apr", role="approver",
                                      comment="ok", now=NOW)
        self.assertEqual(record["decision"], "aprovado")
        self.assertEqual(record["plan_digest"], self.plan["digest"])
        self.assertEqual(record["expires_at"],
                         iso(NOW + dt.timedelta(hours=72)))
        plan = self.store.get(TENANT, "plan", self.plan_id)
        self.assertEqual(plan["status"], PlanStatus.APPROVED.value)
        approval, why = self.service.approval_state(plan, now=NOW)
        self.assertIsNotNone(approval)
        self.assertEqual(why, "")

    def test_double_approve_refused(self):
        self.service.approve(TENANT, self.plan_id, "apr", role="approver", now=NOW)
        with self.assertRaises(ApprovalError):
            self.service.approve(TENANT, self.plan_id, "apr2", role="approver", now=NOW)

    def test_tamper_after_approval_is_detected(self):
        self.service.approve(TENANT, self.plan_id, "apr", role="approver", now=NOW)
        plan = self.store.get(TENANT, "plan", self.plan_id)
        plan["steps"][2]["to_version"] = "9.9.9"
        approval, why = self.service.approval_state(plan, now=NOW)
        self.assertIsNone(approval)
        self.assertIn("digest", why)

        self.store.put(TENANT, "plan", plan, self.plan_id)
        executor = RemediationExecutor(self.store, FakeOriAgent())
        with self.assertRaises(ExecutorError) as ctx:
            executor.run(TENANT, self.plan_id, "exec", role="operator",
                         dry_run=False, now=NOW)
        self.assertIn("alterado", str(ctx.exception))

    def test_expired_approval(self):
        self.service.approve(TENANT, self.plan_id, "apr", role="approver", now=NOW)
        plan = self.store.get(TENANT, "plan", self.plan_id)
        late = NOW + dt.timedelta(hours=73)
        approval, why = self.service.approval_state(plan, now=late)
        self.assertIsNone(approval)
        self.assertEqual(why, "aprovacao expirada")

        executor = RemediationExecutor(self.store, FakeOriAgent())
        with self.assertRaises(ExecutorError) as ctx:
            executor.run(TENANT, self.plan_id, "exec", role="operator",
                         dry_run=False, now=late)
        self.assertIn("expirada", str(ctx.exception))

    def test_reject_requires_reason(self):
        with self.assertRaises(ApprovalError):
            self.service.reject(TENANT, self.plan_id, "apr", role="approver",
                                reason="curto", now=NOW)
        record = self.service.reject(
            TENANT, self.plan_id, "apr", role="approver",
            reason="janela conflita com o fechamento contabil", now=NOW)
        self.assertEqual(record["decision"], "rejeitado")
        plan = self.store.get(TENANT, "plan", self.plan_id)
        self.assertEqual(plan["status"], PlanStatus.REJECTED.value)

    def test_submit_after_reject_resets_approvals(self):
        self.service.reject(TENANT, self.plan_id, "apr", role="approver",
                            reason="janela conflita com o fechamento contabil", now=NOW)
        plan = self.service.submit(TENANT, self.plan_id, "ops", role="operator")
        self.assertEqual(plan["status"], PlanStatus.PENDING.value)
        self.assertEqual(plan["approvals"], [])
        self.assertTrue(plan["digest"])

    def test_approval_audited_and_chain_valid(self):
        self.service.approve(TENANT, self.plan_id, "apr", role="approver", now=NOW)
        actions = [r["action"] for r in self.store.audit_rows(tenant_id=TENANT, limit=100)]
        self.assertIn("plano.aprovado", actions)
        ok, total, _bad = self.store.audit_verify()
        self.assertTrue(ok)
        self.assertGreater(total, 0)


if __name__ == "__main__":
    unittest.main()