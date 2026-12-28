"""Testes da ponte com o scanner, hidratacao de config e CLI ponta a ponta."""
import contextlib
import dataclasses as dc
import io
import json
import os
import sqlite3
import tempfile
import unittest

from ori_vulnfix import adapter, cli
from ori_vulnfix.agent import FakeOriAgent
from ori_vulnfix.approvals import ApprovalService
from ori_vulnfix.executor import (ExecutorError, RemediationExecutor,
                                  hydrate_config_steps)
from ori_vulnfix.models import FindingRef
from ori_vulnfix.planner import ACTION_APPLY, RemediationPlanner
from ori_vulnfix.report import sanitize
from tests.fixtures import (NOW, TENANT, build_plan, finding_dict, host_doc,
                            make_policy, make_resolver, make_scanner_db,
                            make_store, read_scanner_doc, seed_hosts, write_json)


class AdapterTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.scanner_db = make_scanner_db(
            os.path.join(self.tmp, "scanner.db"),
            findings=[finding_dict(fid="fnd_1")],
            targets=[{"id": "t1", "value": "10.0.0.0/24"},
                     {"id": "t2", "value": "10.0.0.7", "criticality": "high",
                      "asset_id": "AST-7", "enabled": True}])
        self.store = make_store(self.tmp)

    def tearDown(self):
        self.store.close()

    def test_reader_reads_and_is_read_only(self):
        reader = adapter.ScannerReader(self.scanner_db)
        findings = reader.findings(TENANT)
        self.assertEqual([f["id"] for f in findings], ["fnd_1"])
        conn = reader._connect()
        try:
            with self.assertRaises(sqlite3.OperationalError):
                conn.execute(
                    "INSERT INTO docs(id,tenant_id,kind,version,data,created_at,updated_at)"
                    " VALUES('x','t','finding',1,'{}','now','now')")
        finally:
            conn.close()

    def test_reader_missing_db(self):
        with self.assertRaises(adapter.AdapterError):
            adapter.ScannerReader(os.path.join(self.tmp, "nao_existe.db"))

    def test_from_scanner_maps_evidence(self):
        doc = finding_dict(fid="fnd_9", product="oriweb", version="2.4.49")
        ref = FindingRef.from_scanner(doc)
        self.assertEqual(ref.id, "fnd_9")
        self.assertEqual(ref.product, "oriweb")
        self.assertEqual(ref.version, "2.4.49")
        self.assertEqual(ref.cves, ["ORI-EX-0001"])
        self.assertEqual(ref.asset_id, "AST-1")

    def test_load_findings_with_filters(self):
        provider = lambda tenant: [finding_dict(fid="f1", host="10.0.0.5"),
                                   finding_dict(fid="f2", host="10.0.0.6")]
        self.assertEqual(len(adapter.load_findings(provider, TENANT)), 2)
        only = adapter.load_findings(provider, TENANT, host="10.0.0.6")
        self.assertEqual([f.id for f in only], ["f2"])

    def test_load_inventory_merges_store_and_scanner(self):
        seed_hosts(self.store, [host_doc("10.0.0.5")])
        reader = adapter.ScannerReader(self.scanner_db)
        inventory = adapter.load_inventory(self.store, TENANT, reader=reader)
        hosts = {h["host"] for h in inventory}
        self.assertEqual(hosts, {"10.0.0.5", "10.0.0.7"})   # CIDR ignorado
        item = next(h for h in inventory if h["host"] == "10.0.0.7")
        self.assertEqual(item["asset_id"], "AST-7")

    def test_finding_updater_resolved_reopened_and_mitigated(self):
        updater = adapter.make_finding_updater(self.scanner_db)
        self.assertTrue(updater(TENANT, "fnd_1", "resolvido", {"scan_id": "s1"}))
        doc = read_scanner_doc(self.scanner_db, "fnd_1")
        self.assertEqual(doc["status"], "resolvido")
        self.assertTrue(doc["closed_at"])
        self.assertEqual(doc["events"][-1]["event"], "remediacao.resolvido")

        # mitigado NAO altera o status do scanner: apenas anota prazo
        self.assertTrue(updater(TENANT, "fnd_1", "mitigado",
                                {"prazo": "2027-01-30T12:00:00+00:00"}))
        doc = read_scanner_doc(self.scanner_db, "fnd_1")
        self.assertEqual(doc["status"], "resolvido")
        self.assertEqual(doc["mitigation_status"], "mitigado")
        self.assertEqual(doc["mitigation_deadline"], "2027-01-30T12:00:00+00:00")

        self.assertTrue(updater(TENANT, "fnd_1", "aberto",
                                {"motivo": "reaberto_por_reteste"}))
        self.assertEqual(read_scanner_doc(self.scanner_db, "fnd_1")["status"], "aberto")
        self.assertFalse(updater(TENANT, "nao_existe", "resolvido", {}))

    def test_bridge_retest_flow(self):
        updater = adapter.make_finding_updater(self.scanner_db)
        bridge = adapter.ScannerBridge(
            self.store,
            finding_provider=lambda tenant: [finding_dict(fid="fnd_1")],
            finding_updater=updater,
            inventory_provider=lambda tenant: [{"id": "t2", "value": "10.0.0.5"}],
            scan_runner=lambda tenant, hosts: {"scan_id": "scan_1", "findings": []})
        self.assertEqual([f.id for f in bridge.findings(TENANT)], ["fnd_1"])
        plan = build_plan(self.store, [finding_dict(fid="fnd_1")],
                          [host_doc("10.0.0.5")], resolver=make_resolver(),
                          actor="ops", now=NOW)
        plan["status"] = "executado"
        self.store.put(TENANT, "plan", plan, plan["id"])
        result = bridge.run_retest(TENANT, ["10.0.0.5"])
        record = bridge.apply_retest(TENANT, plan["id"], result, "ops")
        self.assertTrue(record["confirmed"])
        self.assertEqual(read_scanner_doc(self.scanner_db, "fnd_1")["status"],
                         "resolvido")

    def test_bridge_requires_scan_runner(self):
        bridge = adapter.ScannerBridge(self.store)
        with self.assertRaises(adapter.AdapterError):
            bridge.run_retest(TENANT, ["10.0.0.5"])


class HydrationTests(unittest.TestCase):
    def setUp(self):
        self.store = make_store(tempfile.mkdtemp())
        self.resolver = make_resolver()
        self.tls = finding_dict(fid="fnd_tls", product="oriweb", version="",
                                check_id="ORI-TLS-PROTOCOLO-LEGADO",
                                cves=["ORI-EX-0004"])

    def tearDown(self):
        self.store.close()

    def _raw_plan(self):
        planner = RemediationPlanner(make_policy(), self.resolver)
        plan = planner.build_plan([FindingRef.from_scanner(self.tls)],
                                  [host_doc("10.0.0.5")], resolver=self.resolver,
                                  policy=planner.policy, actor="ops", now=NOW)
        return dc.asdict(plan)

    def test_hydrate_sets_config_on_apply_and_verify(self):
        plan = self._raw_plan()
        apply_step = [s for s in plan["steps"] if s["action"] == ACTION_APPLY][0]
        self.assertEqual(apply_step["kind"], "config")
        self.assertFalse(apply_step.get("config_value"))
        digest_before = plan["digest"]
        hydrate_config_steps(plan, [self.tls], self.resolver)
        self.assertEqual(apply_step["config_key"], "tls.min_version")
        self.assertEqual(apply_step["config_value"], "TLSv1.2")
        self.assertEqual(apply_step["to_version"], "TLSv1.2")
        verify_step = [s for s in plan["steps"] if s["action"] == "verificar_local"][0]
        self.assertEqual(verify_step["kind"], "config")
        self.assertEqual(verify_step["config_value"], "TLSv1.2")
        self.assertNotEqual(plan["digest"], digest_before)

    def test_hydrate_refuses_approved_plan(self):
        plan = self._raw_plan()
        plan["approvals"] = [{"id": "apr_1", "decision": "aprovado"}]
        with self.assertRaises(ExecutorError):
            hydrate_config_steps(plan, [self.tls], self.resolver)

    def test_execute_config_plan(self):
        seed_hosts(self.store, [host_doc("10.0.0.5")])
        plan = build_plan(self.store, [self.tls], [host_doc("10.0.0.5")],
                          resolver=self.resolver, actor="ops", now=NOW)
        ApprovalService(self.store).approve(TENANT, plan["id"], "apr",
                                            role="approver", now=NOW)
        agent = FakeOriAgent(hosts={"10.0.0.5": {"config": {"tls.min_version": "TLSv1"}}})
        execution = RemediationExecutor(self.store, agent).run(
            TENANT, plan["id"], "exec", role="operator", dry_run=False, now=NOW)
        self.assertEqual(execution["status"], "concluida")
        self.assertEqual(agent.state["10.0.0.5"]["config"]["tls.min_version"], "TLSv1.2")


class ReportSanitizeTests(unittest.TestCase):
    def test_sanitize_masks_secrets(self):
        payload = {"host": "10.0.0.5", "credential_ref": "env:ORI_TEST",
                   "nested": [{"password": "abc", "token": "xyz"}], "ok": "valor"}
        clean = sanitize(payload)
        self.assertEqual(clean["credential_ref"], "***")
        self.assertEqual(clean["nested"][0]["password"], "***")
        self.assertEqual(clean["nested"][0]["token"], "***")
        self.assertEqual(clean["ok"], "valor")


class CliFlowTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.db = os.path.join(self.tmp, "fix.db")
        self.findings_path = write_json(os.path.join(self.tmp, "findings.json"),
                                        [finding_dict(fid="fnd_1")])
        self.empty_path = write_json(os.path.join(self.tmp, "vazio.json"), [])
        self.host = "10.0.0.5"

    def _cli(self, *args):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = cli.main(["--db", self.db] + list(args))
        return code, out.getvalue(), err.getvalue()

    def _ident(self, actor="ops", role="operator"):
        return ["--tenant", TENANT, "--actor", actor, "--role", role]

    def test_full_flow(self):
        code, _, _ = self._cli("init")
        self.assertEqual(code, 0)

        code, out, _ = self._cli(
            "host-add", *self._ident(), "--host", self.host,
            "--criticality", "high", "--exposure", "internet",
            "--credential-ref", "env:ORI_TEST_SECRET")
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(out)["host"], self.host)

        code, out, _ = self._cli(
            "plan-build", *self._ident(), "--findings-file", self.findings_path)
        self.assertEqual(code, 0)
        built = json.loads(out)
        self.assertEqual(built["status"], "aguardando_aprovacao")
        self.assertEqual(built["passos"], 5)
        plan_id = built["plan_id"]

        code, _, _ = self._cli("plan-submit", *self._ident(), "--plan", plan_id)
        self.assertEqual(code, 0)

        # --real sem aprovacao: falha clara (codigo 2)
        code, _, err = self._cli("plan-execute", *self._ident("exec"), "--plan",
                                 plan_id, "--real")
        self.assertEqual(code, 2)
        self.assertIn("execucao recusada", err)
        self.assertIn("aguardando_aprovacao", err)

        code, out, _ = self._cli("plan-approve", *self._ident("apr", "approver"),
                                 "--plan", plan_id)
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(out)["decision"], "aprovado")

        code, out, _ = self._cli("plan-execute", *self._ident("exec"),
                                 "--plan", plan_id)
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(out)["modo"], "simulacao")

        code, out, _ = self._cli("plan-execute", *self._ident("exec"),
                                 "--plan", plan_id, "--real")
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(out)["status"], "concluida")

        code, _, err = self._cli("plan-execute", *self._ident("exec"),
                                 "--plan", plan_id, "--real")
        self.assertEqual(code, 2)   # plano ja executado

        code, out, _ = self._cli("retest-schedule", *self._ident(), "--plan", plan_id)
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(out)["status"], "agendado")

        code, out, _ = self._cli("retest-register", *self._ident(), "--plan",
                                 plan_id, "--scan-id", "scan_1",
                                 "--findings-file", self.empty_path)
        self.assertEqual(code, 0)
        registered = json.loads(out)
        self.assertTrue(registered["confirmado"])
        self.assertEqual(registered["resolvidos"], ["fnd_1"])

        code, out, _ = self._cli("report", *self._ident("view", "viewer"),
                                 "--format", "json")
        self.assertEqual(code, 0)
        cycle = json.loads(out)
        self.assertEqual(len(cycle["planos"]), 1)
        self.assertEqual(cycle["planos"][0]["status"], "verificado")
        self.assertEqual(cycle["planos"][0]["verification"]["status"], "confirmado")
        self.assertEqual(cycle["resumo"]["verificados"], 1)

        code, out, _ = self._cli("audit", "--verify")
        self.assertEqual(code, 0)
        self.assertTrue(json.loads(out)["integridade"])

        code, out, _ = self._cli("gov-dashboard", *self._ident("view", "viewer"))
        self.assertEqual(code, 0)
        dash = json.loads(out)
        self.assertEqual(dash["planos_total"], 1)
        self.assertEqual(dash["verificacoes"]["confirmado"], 1)

    def test_report_never_leaks_secret_value(self):
        os.environ["ORI_TEST_SECRET"] = "valor-secreto-123"
        try:
            self._cli("init")
            self._cli("host-add", *self._ident(), "--host", self.host,
                      "--credential-ref", "env:ORI_TEST_SECRET")
            code, out, _ = self._cli("report", *self._ident("view", "viewer"),
                                     "--format", "json")
            self.assertEqual(code, 0)
            self.assertNotIn("valor-secreto-123", out)
        finally:
            os.environ.pop("ORI_TEST_SECRET", None)


if __name__ == "__main__":
    unittest.main()