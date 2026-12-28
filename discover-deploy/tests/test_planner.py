# tests/test_planner.py
import json
import os
import tempfile
import unittest

from ori_discover.models import Asset, Service
from ori_discover.planner import (METHOD_AGENTLESS_SNMP, METHOD_AGENT_SSH, METHOD_AGENT_WINRM,
                                  METHOD_MANUAL, DeploymentPlan, DeploymentPlanner)
from tests.fakes import make_config


class PlannerTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.config = make_config(self.tmp.name)
        self.planner = DeploymentPlanner(self.config)

    def tearDown(self):
        self.tmp.cleanup()

    def _assets(self):
        return [
            Asset(ip="10.10.0.1", tenant_id="tenant-teste", os_family="linux", os_confidence=0.8,
                  services=[Service(port=22)]),
            Asset(ip="10.10.0.2", tenant_id="tenant-teste", os_family="windows", os_confidence=0.8,
                  services=[Service(port=5985)]),
            Asset(ip="10.10.0.3", tenant_id="tenant-teste", os_family="network", os_confidence=0.6,
                  services=[Service(port=161)]),
            Asset(ip="10.10.0.4", tenant_id="tenant-teste", os_family="unknown", os_confidence=0.1,
                  services=[Service(port=8080)]),
        ]

    def test_metodos_por_perfil(self):
        plan = self.planner.plan(self._assets())
        methods = {action.ip: action.method for action in plan.actions}
        self.assertEqual(methods["10.10.0.1"], METHOD_AGENT_SSH)
        self.assertEqual(methods["10.10.0.2"], METHOD_AGENT_WINRM)
        self.assertEqual(methods["10.10.0.3"], METHOD_AGENTLESS_SNMP)
        self.assertEqual(methods["10.10.0.4"], METHOD_MANUAL)
        manual = next(action for action in plan.actions if action.ip == "10.10.0.4")
        self.assertTrue(manual.blocked)
        self.assertTrue(manual.blockers)

    def test_dry_run_por_padrao_e_sem_segredos(self):
        plan = self.planner.plan(self._assets())
        self.assertTrue(plan.dry_run)
        payload = json.dumps(plan.to_dict(), ensure_ascii=False).lower()
        self.assertNotIn("password", payload)
        self.assertNotIn("senha", payload)
        self.assertNotIn("secret", payload)
        for action in plan.actions:
            if action.credential_ref:
                self.assertEqual(set(action.credential_ref), {"kind", "name"})
                self.assertEqual(action.credential_ref["kind"], "env")

    def test_confianca_baixa_bloqueia_instalacao(self):
        assets = [Asset(ip="10.10.0.9", tenant_id="tenant-teste", os_family="linux",
                        os_confidence=0.30, services=[Service(port=22)])]
        plan = self.planner.plan(assets)
        action = plan.actions[0]
        self.assertTrue(action.blocked)
        self.assertIn("confiança de SO baixa", action.blockers[0])

    def test_hash_reproduzivel_e_sensivel(self):
        assets = self._assets()
        plan_a = self.planner.plan(assets)
        plan_b = self.planner.plan(assets)
        self.assertEqual(plan_a.plan_hash(), plan_b.plan_hash())
        self.assertEqual(plan_a.approval_token(), plan_a.plan_hash())
        self.assertTrue(plan_a.plan_id.startswith("plan-"))
        changed = DeploymentPlan.from_dict(plan_a.to_dict())
        changed.actions[0].method = METHOD_MANUAL
        self.assertNotEqual(changed.plan_hash(), plan_a.plan_hash())

    def test_serializacao_ida_e_volta(self):
        plan = self.planner.plan(self._assets())
        restored = DeploymentPlan.from_dict(json.loads(json.dumps(plan.to_dict())))
        self.assertEqual(restored.plan_hash(), plan.plan_hash())
        self.assertEqual(len(restored.actions), len(plan.actions))


if __name__ == "__main__":
    unittest.main()