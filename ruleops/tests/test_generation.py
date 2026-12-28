import unittest

from ruleops import audit, documents, events, operations, rules
from tests.helpers import (RULE_BRUTE, RULE_EXFIL, RULE_MALWARE, TS, make_env,
                           version_count)


class GenerationTests(unittest.TestCase):

    def setUp(self):
        self.conn, self.tenant = make_env(require_approval=False)

    def _rule(self, spec):
        return rules.create_rule(self.conn, self.tenant, "adm", spec, ts=TS)

    def test_enable_generates_playbook_and_runbook(self):
        rule = self._rule(RULE_BRUTE)
        out = operations.enable_rule(self.conn, self.tenant, "ana", rule["id"], ts=TS)
        self.assertEqual(out["status"], "enabled")
        self.assertEqual(sorted(out["generated"]), ["playbook", "runbook"])

        pb = documents.current(self.conn, self.tenant, "playbook", rule["id"])
        rb = documents.current(self.conn, self.tenant, "runbook", rule["id"])
        self.assertEqual(pb["version"], 1)
        self.assertEqual(rb["version"], 1)
        self.assertEqual(pb["status"], "approved")
        self.assertEqual(rb["status"], "approved")
        self.assertEqual(pb["format"], "yaml")
        self.assertEqual(rb["format"], "markdown")
        self.assertEqual(len(pb["content_hash"]), 64)

        self.assertEqual(rules.get_rule(self.conn, self.tenant, rule["id"])["status"],
                         "enabled")
        self.assertTrue(audit.verify_chain(self.conn, self.tenant))

    def test_events_emitted_in_order(self):
        rule = self._rule(RULE_BRUTE)
        operations.enable_rule(self.conn, self.tenant, "ana", rule["id"], ts=TS)
        types = [e["type"] for e in events.list_events(self.conn, self.tenant)]
        self.assertEqual(types, ["playbook.generated", "runbook.generated", "rule.enabled"])

    def test_playbook_structure_and_guardrails(self):
        rule = self._rule(RULE_BRUTE)
        operations.enable_rule(self.conn, self.tenant, "ana", rule["id"], ts=TS)
        text = documents.current(self.conn, self.tenant, "playbook", rule["id"])["content"]
        for marker in ("apiVersion: ori.ruleops/v1", "kind: ResponsePlaybook",
                       "trigger:", "sla:", "notifications:", "enrichment:",
                       "stages:", "triage:", "containment:", "eradication:",
                       "recovery:", "guardrails:",
                       "default_execution_mode: dry_run",
                       "destructive_actions_require_human_approval: true",
                       "approval_required: true", "mode: dry_run",
                       "closure_criteria:"):
            self.assertIn(marker, text)
        self.assertIn("triage_minutes: 15", text)  # severidade high
        self.assertIn(rule["name"], text)
        self.assertIn(rule["id"], text)

    def test_runbook_has_all_sections(self):
        rule = self._rule(RULE_BRUTE)
        operations.enable_rule(self.conn, self.tenant, "ana", rule["id"], ts=TS)
        text = documents.current(self.conn, self.tenant, "runbook", rule["id"])["content"]
        for n in range(1, 12):
            self.assertIn("## %d." % n, text)
        self.assertIn("Finalidade da regra", text)
        self.assertIn("MITRE", text)
        self.assertIn("Triagem", text)
        self.assertIn("verdadeiro positivo", text)
        self.assertIn("Escalonamento", text)
        self.assertIn("Nao fazer", text)
        self.assertIn("DFIR", text)
        self.assertIn("Ajuste fino", text)
        self.assertIn("desabilitar", text)
        self.assertIn("Historico de versoes", text)
        self.assertIn("source=auth", text)
        self.assertIn("falhas=8", text)
        self.assertIn("T1110.001", text)

    def test_deterministic_generation_same_hash(self):
        c1, t1 = make_env(require_approval=False, tenant="tnt-x", name="X")
        c2, t2 = make_env(require_approval=False, tenant="tnt-x", name="X")
        r1 = rules.create_rule(c1, t1, "adm", RULE_BRUTE, ts=TS)
        r2 = rules.create_rule(c2, t2, "adm", RULE_BRUTE, ts=TS)
        operations.enable_rule(c1, t1, "ana", r1["id"], ts=TS)
        operations.enable_rule(c2, t2, "ana", r2["id"], ts=TS)
        for kind in ("playbook", "runbook"):
            h1 = documents.current(c1, t1, kind, r1["id"])["content_hash"]
            h2 = documents.current(c2, t2, kind, r2["id"])["content_hash"]
            self.assertEqual(h1, h2)

    def test_categories_generate_different_stages_and_queries(self):
        r_brute = self._rule(RULE_BRUTE)
        r_mal = self._rule(RULE_MALWARE)
        r_exf = self._rule(RULE_EXFIL)
        for r in (r_brute, r_mal, r_exf):
            operations.enable_rule(self.conn, self.tenant, "ana", r["id"], ts=TS)

        pb_brute = documents.current(self.conn, self.tenant, "playbook", r_brute["id"])["content"].lower()
        pb_mal = documents.current(self.conn, self.tenant, "playbook", r_mal["id"])["content"].lower()
        pb_exf = documents.current(self.conn, self.tenant, "playbook", r_exf["id"])["content"].lower()

        self.assertIn("bloqueio temporario do ip", pb_brute)
        self.assertNotIn("isolar host", pb_brute)
        self.assertIn("isolar host", pb_mal)
        self.assertNotIn("isolar host", pb_exf)
        self.assertIn("cortar destino externo", pb_exf)
        self.assertNotEqual(pb_brute, pb_mal)
        self.assertNotEqual(pb_mal, pb_exf)

        rb_brute = documents.current(self.conn, self.tenant, "runbook", r_brute["id"])["content"]
        rb_mal = documents.current(self.conn, self.tenant, "runbook", r_mal["id"])["content"]
        rb_exf = documents.current(self.conn, self.tenant, "runbook", r_exf["id"])["content"]
        self.assertIn("source=auth", rb_brute)
        self.assertIn("source=edr", rb_mal)
        self.assertIn("bytes_out", rb_exf)
        self.assertNotEqual(rb_brute, rb_mal)

    def test_no_duplicate_when_active_playbook_exists(self):
        rule = self._rule(RULE_BRUTE)
        operations.enable_rule(self.conn, self.tenant, "ana", rule["id"], ts=TS)
        # desabilita preservando documentos ativos (suspensao temporaria)
        operations.disable_rule(self.conn, self.tenant, "ana", rule["id"],
                                inactivate_docs=False, ts=TS)
        out = operations.enable_rule(self.conn, self.tenant, "ana", rule["id"], ts=TS)
        self.assertEqual(out["status"], "enabled")
        self.assertEqual(out["generated"], [])
        self.assertEqual(version_count(self.conn, self.tenant, "playbook", rule["id"]), 1)
        self.assertEqual(version_count(self.conn, self.tenant, "runbook", rule["id"]), 1)
        generated_events = events.list_events(self.conn, self.tenant,
                                              "playbook.generated")
        self.assertEqual(len(generated_events), 1)
        actions = [a["action"] for a in audit.entries(self.conn, self.tenant)]
        self.assertIn("doc.reused", actions)

    def test_pending_approval_flow_when_tenant_requires_approval(self):
        conn, tenant = make_env(require_approval=True, tenant="tnt-b", name="B")
        rule = rules.create_rule(conn, tenant, "adm", RULE_BRUTE, ts=TS)
        out = operations.enable_rule(conn, tenant, "ana", rule["id"], ts=TS)
        self.assertEqual(out["status"], "pending_approval")
        self.assertEqual(out["pending"], ["playbook", "runbook"])
        self.assertEqual(rules.get_rule(conn, tenant, rule["id"])["status"], "disabled")

        res1 = operations.approve_document(conn, tenant, "apr", "playbook",
                                           out["playbook_id"], "ok", ts=TS)
        self.assertEqual(res1["status"], "approved")
        self.assertEqual(rules.get_rule(conn, tenant, rule["id"])["status"], "disabled")

        res2 = operations.approve_document(conn, tenant, "apr", "runbook",
                                           out["runbook_id"], "ok", ts=TS)
        self.assertEqual(res2["status"], "approved")
        self.assertEqual(rules.get_rule(conn, tenant, rule["id"])["status"], "enabled")
        types = [e["type"] for e in events.list_events(conn, tenant)]
        self.assertEqual(types, ["playbook.generated", "runbook.generated",
                                 "rule.enabled"])
        self.assertTrue(audit.verify_chain(conn, tenant))

    def test_disable_and_reenable_preserve_versions(self):
        rule = self._rule(RULE_BRUTE)
        operations.enable_rule(self.conn, self.tenant, "ana", rule["id"], ts=TS)
        operations.disable_rule(self.conn, self.tenant, "ana", rule["id"], ts=TS)

        pb = documents.current(self.conn, self.tenant, "playbook", rule["id"])
        rb = documents.current(self.conn, self.tenant, "runbook", rule["id"])
        self.assertEqual(pb["status"], "inactive")
        self.assertEqual(rb["status"], "inactive")

        operations.enable_rule(self.conn, self.tenant, "ana", rule["id"], ts=TS)
        pb2 = documents.current(self.conn, self.tenant, "playbook", rule["id"])
        rb2 = documents.current(self.conn, self.tenant, "runbook", rule["id"])
        self.assertEqual(pb2["status"], "approved")
        self.assertEqual(rb2["status"], "approved")
        self.assertEqual(pb2["id"], pb["id"])
        self.assertEqual(rb2["id"], rb["id"])
        self.assertEqual(version_count(self.conn, self.tenant, "playbook", rule["id"]), 1)
        self.assertEqual(version_count(self.conn, self.tenant, "runbook", rule["id"]), 1)
        actions = [a["action"] for a in audit.entries(self.conn, self.tenant)]
        self.assertIn("doc.inactivated", actions)
        self.assertIn("doc.reactivated", actions)


if __name__ == "__main__":
    unittest.main()