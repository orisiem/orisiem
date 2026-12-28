"""Testes de execucao controlada (dry-run, canario, falha) e rollback."""
import datetime as dt
import tempfile
import unittest

from ori_vulnfix.agent import FakeOriAgent
from ori_vulnfix.approvals import ApprovalService
from ori_vulnfix.executor import ExecutorError, RemediationExecutor
from ori_vulnfix.models import PlanStatus, UTC, iso
from ori_vulnfix.planner import ACTION_APPLY, ACTION_VERIFY
from ori_vulnfix.policy import MaintenanceWindow
from ori_vulnfix.rbac import AccessDenied
from ori_vulnfix.rollback import RollbackService
from tests.fixtures import (NOW, TENANT, build_plan, finding_dict, host_doc,
                            make_policy, make_resolver, make_store, seed_hosts)


class ExecutorTests(unittest.TestCase):
    def setUp(self):
        self.store = make_store(tempfile.mkdtemp())
        self.resolver = make_resolver()
        self.host = host_doc("10.0.0.5", group="canario")
        seed_hosts(self.store, [self.host])

    def tearDown(self):
        self.store.close()

    def _approved_plan(self, findings=None, hosts=None, policy=None, now=NOW):
        hosts = hosts or [self.host]
        seed_hosts(self.store, hosts)
        findings = findings or [finding_dict(host=hosts[0]["host"], fid="fnd_1")]
        plan = build_plan(self.store, findings, hosts, policy=policy,
                          resolver=self.resolver, actor="ops", now=now)
        ApprovalService(self.store).approve(TENANT, plan["id"], "apr",
                                            role="approver", now=now)
        return self.store.get(TENANT, "plan", plan["id"])

    def test_dry_run_does_not_call_agent(self):
        plan = self._approved_plan()
        agent = FakeOriAgent(hosts={"10.0.0.5": {"packages": {"oriweb-server": "2.4.49"}}})
        execution = RemediationExecutor(self.store, agent).run(
            TENANT, plan["id"], "exec", role="operator", dry_run=True, now=NOW)
        self.assertEqual(execution["mode"], "simulacao")
        self.assertEqual(execution["status"], "simulacao")
        self.assertEqual(agent.calls, [])
        self.assertEqual(agent.state["10.0.0.5"]["packages"]["oriweb-server"], "2.4.49")
        stored = self.store.get(TENANT, "plan", plan["id"])
        self.assertEqual(stored["status"], PlanStatus.APPROVED.value)

    def test_real_execution_updates_host_and_plan(self):
        plan = self._approved_plan()
        agent = FakeOriAgent(hosts={"10.0.0.5": {"packages": {"oriweb-server": "2.4.49"}}})
        execution = RemediationExecutor(self.store, agent).run(
            TENANT, plan["id"], "exec", role="operator", dry_run=False, now=NOW)
        self.assertEqual(execution["status"], "concluida")
        self.assertEqual(execution["host_status"], {"10.0.0.5": "concluido"})
        self.assertEqual(agent.state["10.0.0.5"]["packages"]["oriweb-server"], "2.4.51")
        self.assertEqual([c["action"] for c in agent.calls],
                         ["snapshot", "aplicar_pacote", "verificar_versao"])
        stored = self.store.get(TENANT, "plan", plan["id"])
        self.assertEqual(stored["status"], PlanStatus.EXECUTED.value)
        self.assertEqual(stored["executed_at"], iso(NOW))
        self.assertTrue(all(s["status"] == "concluido" for s in stored["steps"]))

    def test_canary_first_order(self):
        hosts = [host_doc("10.0.0.2", group="producao"),
                 host_doc("10.0.0.1", group="canario"),
                 host_doc("10.0.0.3", group="piloto")]
        findings = [finding_dict(host=h["host"], fid="f_" + h["host"]) for h in hosts]
        plan = self._approved_plan(findings=findings, hosts=hosts)
        execution = RemediationExecutor(self.store, FakeOriAgent()).run(
            TENANT, plan["id"], "exec", role="operator", dry_run=True, now=NOW)
        self.assertEqual(execution["results"][0]["host"], "10.0.0.1")
        order = []
        for result in execution["results"]:
            if result["host"] not in order:
                order.append(result["host"])
        self.assertEqual(order, ["10.0.0.1", "10.0.0.3", "10.0.0.2"])

    def test_canary_failure_locks_batch(self):
        hosts = [host_doc("10.0.0.1", group="canario"),
                 host_doc("10.0.0.2", group="piloto"),
                 host_doc("10.0.0.3", group="producao")]
        findings = [finding_dict(host=h["host"], fid="f_" + h["host"]) for h in hosts]
        plan = self._approved_plan(findings=findings, hosts=hosts)
        agent = FakeOriAgent(
            hosts={h["host"]: {"packages": {"oriweb-server": "2.4.49"}} for h in hosts},
            fail_actions={("10.0.0.1", "aplicar_pacote")})
        execution = RemediationExecutor(self.store, agent).run(
            TENANT, plan["id"], "exec", role="operator", dry_run=False, now=NOW)
        self.assertEqual(execution["host_status"]["10.0.0.1"], "falhou")
        self.assertEqual(execution["host_status"]["10.0.0.2"], "pulado")
        self.assertEqual(execution["host_status"]["10.0.0.3"], "pulado")
        self.assertIn("10.0.0.1", execution["aborted_reason"])
        self.assertEqual(execution["status"], "falhou")
        self.assertEqual(execution["rollbacks"][0]["host"], "10.0.0.1")
        self.assertEqual(execution["rollbacks"][0]["status"], "revertido")
        self.assertEqual(agent.state["10.0.0.1"]["packages"]["oriweb-server"], "2.4.49")
        self.assertEqual(agent.state["10.0.0.2"]["packages"]["oriweb-server"], "2.4.49")
        stored = self.store.get(TENANT, "plan", plan["id"])
        self.assertEqual(stored["status"], PlanStatus.ROLLED_BACK.value)
        skipped = [s for s in stored["steps"] if s["host"] == "10.0.0.2"]
        self.assertTrue(all(s["status"] == "ignorado" for s in skipped))

    def test_verify_failure_triggers_automatic_rollback(self):
        plan = self._approved_plan()
        agent = FakeOriAgent(
            hosts={"10.0.0.5": {"packages": {"oriweb-server": "2.4.49"}}},
            verify_mismatch={"10.0.0.5"})
        execution = RemediationExecutor(self.store, agent).run(
            TENANT, plan["id"], "exec", role="operator", dry_run=False, now=NOW)
        self.assertEqual(execution["host_status"]["10.0.0.5"], "falhou")
        self.assertEqual(execution["rollbacks"][0]["status"], "revertido")
        self.assertEqual(agent.state["10.0.0.5"]["packages"]["oriweb-server"], "2.4.49")
        stored = self.store.get(TENANT, "plan", plan["id"])
        apply_step = [s for s in stored["steps"] if s["action"] == ACTION_APPLY][0]
        verify_step = [s for s in stored["steps"] if s["action"] == ACTION_VERIFY][0]
        self.assertEqual(apply_step["status"], "revertido")
        self.assertEqual(verify_step["status"], "falhou")

    def test_refuses_plan_without_approval(self):
        plan = build_plan(self.store, [finding_dict()], [self.host],
                          resolver=self.resolver, actor="ops")
        self.assertEqual(plan["status"], PlanStatus.PENDING.value)
        with self.assertRaises(AccessDenied):
            RemediationExecutor(self.store, FakeOriAgent()).run(
                TENANT, plan["id"], "exec", role="operator", dry_run=False, now=NOW)

    def test_refuses_creator_as_executor(self):
        plan = self._approved_plan()
        with self.assertRaises(AccessDenied):
            RemediationExecutor(self.store, FakeOriAgent()).run(
                TENANT, plan["id"], "ops", role="operator", dry_run=False, now=NOW)

    def test_refuses_outside_window(self):
        window = MaintenanceWindow(weekdays=(0, 1, 2, 3, 4, 5, 6),
                                   start="22:00", end="23:00", tz="UTC")
        inside = dt.datetime(2026, 12, 27, 22, 30, tzinfo=UTC)
        plan = self._approved_plan(policy=make_policy(window=window), now=inside)
        outside = dt.datetime(2026, 12, 28, 12, 0, tzinfo=UTC)
        with self.assertRaises(ExecutorError) as ctx:
            RemediationExecutor(self.store, FakeOriAgent()).run(
                TENANT, plan["id"], "exec", role="operator", dry_run=False,
                now=outside)
        self.assertIn("janela", str(ctx.exception))


class RollbackTests(unittest.TestCase):
    def setUp(self):
        self.store = make_store(tempfile.mkdtemp())
        self.resolver = make_resolver()

    def tearDown(self):
        self.store.close()

    def _plan_two_hosts(self):
        hosts = [host_doc("10.0.0.1", group="canario"), host_doc("10.0.0.2", group="producao")]
        seed_hosts(self.store, hosts)
        findings = [finding_dict(host="10.0.0.1", fid="f1"),
                    finding_dict(host="10.0.0.2", fid="f2")]
        plan = build_plan(self.store, findings, hosts, resolver=self.resolver,
                          actor="ops", now=NOW)
        for step in plan["steps"]:
            if step["host"] == "10.0.0.1":
                if step["action"] == "snapshot":
                    step["snapshot_id"] = "snap_0001"
                if step["action"] == ACTION_APPLY:
                    step["status"] = "concluido"
        self.store.put(TENANT, "plan", plan, plan["id"])
        return plan

    def test_manual_rollback_only_touched_host(self):
        plan = self._plan_two_hosts()
        agent = FakeOriAgent(hosts={
            "10.0.0.1": {"packages": {"oriweb-server": "2.4.51"}},
            "10.0.0.2": {"packages": {"oriweb-server": "2.4.49"}}})
        service = RollbackService(self.store, agent)
        records = service.rollback_plan(TENANT, plan["id"], "ops", role="operator",
                                        reason="rollback manual", now=NOW)
        self.assertEqual(len(records), 1)
        self.assertEqual(records[0]["host"], "10.0.0.1")
        self.assertEqual(records[0]["status"], "revertido")
        self.assertEqual(agent.state["10.0.0.1"]["packages"]["oriweb-server"], "2.4.49")
        self.assertFalse(any(c["host"] == "10.0.0.2" for c in agent.calls))

    def test_rollback_never_touches_untouched_host(self):
        plan = self._plan_two_hosts()
        agent = FakeOriAgent(hosts={"10.0.0.2": {"packages": {"oriweb-server": "2.4.49"}}})
        service = RollbackService(self.store, agent)
        record = service.rollback_host(TENANT, plan, "10.0.0.2", actor="ops",
                                       role="operator", reason="teste", now=NOW)
        self.assertEqual(record["status"], "ignorado")
        self.assertEqual(agent.calls, [])

    def test_rollback_requires_permission(self):
        plan = self._plan_two_hosts()
        service = RollbackService(self.store, FakeOriAgent())
        with self.assertRaises(AccessDenied):
            service.rollback_plan(TENANT, plan["id"], "view", role="viewer",
                                  reason="sem permissao", now=NOW)

    def test_rollback_config_step(self):
        tls = finding_dict(fid="fnd_tls", product="oriweb", version="",
                           check_id="ORI-TLS-PROTOCOLO-LEGADO",
                           cves=["ORI-EX-0004"])
        seed_hosts(self.store, [host_doc("10.0.0.5")])
        plan = build_plan(self.store, [tls], [host_doc("10.0.0.5")],
                          resolver=self.resolver, actor="ops", now=NOW)
        apply_step = [s for s in plan["steps"] if s["action"] == ACTION_APPLY][0]
        apply_step["status"] = "concluido"
        self.store.put(TENANT, "plan", plan, plan["id"])
        agent = FakeOriAgent(hosts={"10.0.0.5": {"config": {"tls.min_version": "TLSv1.2"}}})
        service = RollbackService(self.store, agent)
        record = service.rollback_host(TENANT, plan, "10.0.0.5", actor="ops",
                                       role="operator", reason="reverter config",
                                       now=NOW)
        self.assertEqual(record["status"], "revertido")
        self.assertEqual(agent.state["10.0.0.5"]["config"]["tls.min_version"], "TLSv1")

    def test_rollback_audited(self):
        plan = self._plan_two_hosts()
        agent = FakeOriAgent(hosts={"10.0.0.1": {"packages": {"oriweb-server": "2.4.51"}}})
        RollbackService(self.store, agent).rollback_plan(
            TENANT, plan["id"], "ops", role="operator", reason="auditoria", now=NOW)
        actions = [r["action"] for r in self.store.audit_rows(tenant_id=TENANT)]
        self.assertIn("rollback.executado", actions)
        self.assertTrue(self.store.audit_verify()[0])


if __name__ == "__main__":
    unittest.main()