import unittest

from ruleops import audit, console, coverage, documents, events, operations, rules, seed
from ruleops.rbac import PermissionDenied
from ruleops.rules import TenantMismatch
from tests.helpers import (RULE_BRUTE, TS, add_tenant, make_env, version_count)


class LifecycleTests(unittest.TestCase):

    def setUp(self):
        self.conn, self.tenant = make_env(require_approval=False)
        self.rule = rules.create_rule(self.conn, self.tenant, "adm", RULE_BRUTE, ts=TS)
        operations.enable_rule(self.conn, self.tenant, "ana", self.rule["id"], ts=TS)

    def test_threshold_change_creates_new_runbook_version_with_diff(self):
        out = operations.update_rule(
            self.conn, self.tenant, "ana", self.rule["id"],
            {"thresholds": {"falhas": 15, "janela_minutos": 10}}, ts=TS)
        self.assertIn("thresholds", out["relevant"])
        self.assertIn("runbook", out["documents"])
        self.assertNotIn("playbook", out["documents"])

        v1, v2 = documents.list_versions(self.conn, self.tenant, "runbook",
                                         self.rule["id"])
        self.assertEqual(v1["status"], "superseded")
        self.assertEqual(v2["version"], 2)
        self.assertEqual(v2["status"], "approved")
        self.assertIsNotNone(v2["diff_summary"])
        self.assertIn("lines_added", v2["diff_summary"])
        self.assertIn("falhas=15", v2["content"])
        self.assertIn("janela_minutos=10", v2["content"])
        self.assertNotEqual(v1["content_hash"], v2["content_hash"])
        self.assertEqual(version_count(self.conn, self.tenant, "playbook",
                                       self.rule["id"]), 1)

        upd = events.list_events(self.conn, self.tenant, "runbook.updated")
        self.assertEqual(len(upd), 1)
        self.assertEqual(upd[0]["payload"]["from_version"], 1)
        self.assertEqual(upd[0]["payload"]["to_version"], 2)
        self.assertIn("diff", upd[0]["payload"])
        self.assertTrue(operations.notifications(self.conn, self.tenant))
        self.assertTrue(audit.verify_chain(self.conn, self.tenant))

    def test_severity_change_versions_both_documents(self):
        out = operations.update_rule(self.conn, self.tenant, "ana",
                                     self.rule["id"], {"severity": "critical"}, ts=TS)
        self.assertIn("severity", out["relevant"])
        self.assertIn("runbook", out["documents"])
        self.assertIn("playbook", out["documents"])
        pb = documents.current(self.conn, self.tenant, "playbook", self.rule["id"])
        rb = documents.current(self.conn, self.tenant, "runbook", self.rule["id"])
        self.assertEqual(pb["version"], 2)
        self.assertEqual(rb["version"], 2)
        self.assertIn("triage_minutes: 5", pb["content"])  # critical

    def test_irrelevant_change_does_not_version_documents(self):
        out = operations.update_rule(self.conn, self.tenant, "ana",
                                     self.rule["id"],
                                     {"description": "Nova descricao"}, ts=TS)
        self.assertEqual(out["relevant"], [])
        self.assertEqual(out["documents"], {})
        self.assertEqual(version_count(self.conn, self.tenant, "runbook",
                                       self.rule["id"]), 1)
        self.assertEqual(events.list_events(self.conn, self.tenant, "runbook.updated"), [])

    def test_coverage_no_gap_after_enable(self):
        cov = coverage.coverage(self.conn, self.tenant)
        self.assertTrue(cov["ok"])
        self.assertEqual(cov["gap_count"], 0)
        self.assertEqual(cov["enabled_rules"], 1)

    def test_coverage_gap_detected_with_override_and_repaired(self):
        rule2 = rules.create_rule(self.conn, self.tenant, "adm",
                                  dict(RULE_BRUTE, id="rl-brute-2",
                                       name="Forca bruta secundaria"), ts=TS)
        out = operations.enable_rule(self.conn, self.tenant, "adm", rule2["id"],
                                     override=True, ts=TS)
        self.assertEqual(out["status"], "enabled")
        cov = coverage.coverage(self.conn, self.tenant)
        self.assertFalse(cov["ok"])
        self.assertEqual(cov["gap_count"], 1)
        self.assertEqual(cov["gaps"][0]["rule_id"], rule2["id"])
        self.assertEqual(cov["gaps"][0]["missing"], ["playbook", "runbook"])

        rep = operations.repair_coverage(self.conn, self.tenant, "adm", ts=TS)
        self.assertTrue(rep["fixed"])
        self.assertTrue(rep["coverage"]["ok"])
        self.assertEqual(rep["coverage"]["gap_count"], 0)

    def test_rbac_denies_expected_actions(self):
        rule2 = rules.create_rule(self.conn, self.tenant, "adm",
                                  dict(RULE_BRUTE, id="rl-brute-3",
                                       name="Terceira regra"), ts=TS)
        with self.assertRaises(PermissionDenied):
            operations.enable_rule(self.conn, self.tenant, "view", rule2["id"], ts=TS)
        with self.assertRaises(PermissionDenied):
            operations.enable_rule(self.conn, self.tenant, "ana", rule2["id"],
                                   override=True, ts=TS)
        pb = documents.current(self.conn, self.tenant, "playbook", self.rule["id"])
        with self.assertRaises(PermissionDenied):
            operations.approve_document(self.conn, self.tenant, "ana", "playbook",
                                        pb["id"], ts=TS)

    def test_audit_chain_detects_tampering(self):
        self.assertTrue(audit.verify_chain(self.conn, self.tenant))
        self.conn.execute(
            "UPDATE audit_log SET payload=? WHERE tenant_id=? AND action='rule.enabled'",
            ('{"tampered":true}', self.tenant),
        )
        self.assertFalse(audit.verify_chain(self.conn, self.tenant))

    def test_tenant_isolation(self):
        add_tenant(self.conn, "tnt-z", "Tenant Z", require_approval=False)
        with self.assertRaises(TenantMismatch):
            rules.get_rule(self.conn, "tnt-z", self.rule["id"])
        pb = documents.current(self.conn, self.tenant, "playbook", self.rule["id"])
        with self.assertRaises(TenantMismatch):
            documents.get_version(self.conn, "tnt-z", "playbook", pb["id"])
        with self.assertRaises(PermissionDenied):
            operations.enable_rule(self.conn, "tnt-z", "ana", self.rule["id"], ts=TS)

        cov_z = coverage.coverage(self.conn, "tnt-z")
        self.assertEqual(cov_z["enabled_rules"], 0)
        self.assertEqual(cov_z["rules"], [])
        self.assertEqual(events.list_events(self.conn, "tnt-z"), [])
        self.assertTrue(audit.verify_chain(self.conn, self.tenant))
        self.assertTrue(audit.verify_chain(self.conn, "tnt-z"))

        rendered = console.render(self.conn, self.tenant, ts=TS)
        self.assertEqual(len(rendered["rows"]), 1)
        self.assertEqual(rendered["rows"][0]["approval"]["state"], "approved")
        self.assertEqual(console.render(self.conn, "tnt-z", ts=TS)["rows"], [])

    def test_seed_demo_creates_three_distinct_categories(self):
        conn, _ = make_env(require_approval=False, tenant="tnt-outro", name="Outro")
        out = seed.seed_demo(conn, tenant_id="tnt-seed", ts=TS)
        self.assertEqual(len(out["created"]), 3)
        self.assertEqual(out["enabled"], ["enabled", "enabled", "enabled"])
        cats = {r["category"] for r in rules.list_rules(conn, "tnt-seed")}
        self.assertEqual(cats, {"brute_force", "exfiltration", "cloud"})
        cov = coverage.coverage(conn, "tnt-seed")
        self.assertTrue(cov["ok"])
        self.assertEqual(cov["enabled_rules"], 3)
        # idempotente: rodar de novo nao duplica regras
        out2 = seed.seed_demo(conn, tenant_id="tnt-seed", ts=TS)
        self.assertEqual(out2["created"], [])


if __name__ == "__main__":
    unittest.main()