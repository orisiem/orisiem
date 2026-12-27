import json
import tempfile
import unittest
from pathlib import Path

from ori.rca.actions import ActionGate
from ori.rca.demo_data import synthetic_case
from ori.rca.engine import RCAEngine
from ori.rca.graph import build_graph
from ori.rca.store import CaseStore
from ori.rca.timeline import build_timeline

ROOT = Path(__file__).resolve().parents[1]


class RCATest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.store = CaseStore(self.tmp.name)
        self.engine = RCAEngine(self.store)
        self.data = synthetic_case()
        self.case_id = self.data["case_id"]

    def tearDown(self):
        self.tmp.cleanup()

    def _run(self, **over):
        d = dict(self.data)
        d.update(over)
        return self.engine.run(
            d["case_id"], d["seed"], d["events"],
            cti=d["cti"], changes=d["changes"],
            observability=d["observability"], baseline=d["baseline"],
        )

    # -- timeline --------------------------------------------------------
    def test_timeline_window_and_pivots(self):
        tl = build_timeline(self.data["seed"], self.data["events"])
        self.assertEqual(tl.counts["total"], 8)
        ids = [e.event_id for e in tl.events]
        self.assertNotIn("EVT-2001", ids)   # outro usuário/ativo
        self.assertNotIn("EVT-2002", ids)   # fora da janela
        stamps = [e.when for e in tl.events]
        self.assertEqual(stamps, sorted(stamps))

    def test_timeline_custom_window(self):
        tl = build_timeline(self.data["seed"], self.data["events"],
                            window_before_min=5, window_after_min=5)
        self.assertEqual({e.event_id for e in tl.events},
                         {"EVT-1003", "EVT-1004", "EVT-1005"})

    def test_cohesion_between_zero_and_one(self):
        tl = build_timeline(self.data["seed"], self.data["events"])
        self.assertGreater(tl.cohesion, 0.0)
        self.assertLessEqual(tl.cohesion, 1.0)

    # -- grafo -----------------------------------------------------------
    def test_graph_blast_radius(self):
        tl = build_timeline(self.data["seed"], self.data["events"])
        g = build_graph(self.data["seed"], tl, max_hops=3)
        hops = {n["id"]: n["hop"] for n in g["nodes"]}
        self.assertEqual(hops["user:ana.souza"], 0)
        self.assertIn("ip:203.0.113.45", hops)
        self.assertGreater(g["blast_radius"]["score"], 0.0)
        self.assertLessEqual(g["blast_radius"]["score"], 1.0)

    # -- pontuação -------------------------------------------------------
    def test_hypotheses_ranked_desc(self):
        rca = self._run()
        scores = [h["score"] for h in rca["hypotheses"]]
        self.assertEqual(scores, sorted(scores, reverse=True))
        self.assertTrue(all(0.0 <= s <= 100.0 for s in scores))
        self.assertEqual(rca["hypotheses"][0]["rank"], 1)
        self.assertEqual(rca["hypotheses"][0]["id"], "credential_compromise")

    def test_cti_raises_score(self):
        with_cti = self._run()
        without = self._run(cti=[])
        top_a = with_cti["hypotheses"][0]["score"]
        top_b = without["hypotheses"][0]["score"]
        self.assertGreater(top_a, top_b)

    def test_baseline_benign_lowers_score(self):
        normal = self._run()
        benign = self._run(baseline={"known_benign": True})
        top_n = normal["hypotheses"][0]["score"]
        top_b = benign["hypotheses"][0]["score"]
        self.assertAlmostEqual(top_b - top_n, -10.0, delta=0.2)

    def test_hypothesis_has_evidence_and_missing(self):
        rca = self._run()
        for h in rca["hypotheses"]:
            self.assertTrue(h["evidence"])
            self.assertTrue(h["missing"])
            self.assertTrue(h["checks"])
            self.assertIn(h["confidence"], {"alta", "média", "baixa", "descartada"})

    # -- auditoria -------------------------------------------------------
    def test_audit_chain_integrity(self):
        self._run()
        self.assertTrue(self.store.verify_audit(self.case_id))
        path = self.store._audit_path(self.case_id)
        lines = path.read_text(encoding="utf-8").splitlines()
        tampered = json.loads(lines[0])
        tampered["payload"]["hypotheses"] = 999
        lines[0] = json.dumps(tampered, ensure_ascii=False)
        path.write_text("\n".join(lines) + "\n", encoding="utf-8")
        self.assertFalse(self.store.verify_audit(self.case_id))

    # -- ações / aprovação ----------------------------------------------
    def test_engine_never_executes_actions(self):
        rca = self._run()
        self.assertTrue(rca["actions"])
        for a in rca["actions"]:
            self.assertEqual(a["status"], "pending_approval")
            self.assertIsNone(a["approval"])
            self.assertIsNone(a["execution"])

    def test_approval_requires_human_identity(self):
        self._run()
        gate = ActionGate(self.store)
        pid = self.store.load_actions(self.case_id)[0]["id"]
        with self.assertRaises(PermissionError):
            gate.approve(self.case_id, pid, "engine")
        with self.assertRaises(PermissionError):
            gate.approve(self.case_id, pid, "")
        ok = gate.approve(self.case_id, pid, "flavia.teixeira", "confirmado no plantão")
        self.assertEqual(ok["status"], "approved")
        self.assertEqual(ok["approval"]["by"], "flavia.teixeira")

    def test_execute_requires_approval(self):
        self._run()
        gate = ActionGate(self.store)
        pid = self.store.load_actions(self.case_id)[0]["id"]
        with self.assertRaises(PermissionError):
            gate.execute(self.case_id, pid, "analista", dry_run=True)
        gate.approve(self.case_id, pid, "flavia.teixeira")
        out = gate.execute(self.case_id, pid, "flavia.teixeira", dry_run=True)
        self.assertEqual(out["status"], "executed_dry_run")
        self.assertTrue(out["execution"]["dry_run"])

    def test_reject_blocks_execution(self):
        self._run()
        gate = ActionGate(self.store)
        pid = self.store.load_actions(self.case_id)[0]["id"]
        gate.reject(self.case_id, pid, "flavia.teixeira", "falso positivo")
        with self.assertRaises(PermissionError):
            gate.execute(self.case_id, pid, "flavia.teixeira", dry_run=True)

    # -- tela ------------------------------------------------------------
    def test_panel_has_no_external_resources(self):
        html = (ROOT / "ori" / "rca" / "ui" / "rca_panel.html").read_text(encoding="utf-8")
        self.assertNotIn("http://", html)
        self.assertNotIn("https://", html)
        self.assertNotIn("cdn", html.lower())
        self.assertIn("<svg", html)


if __name__ == "__main__":
    unittest.main()
