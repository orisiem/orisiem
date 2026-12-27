import unittest
from pathlib import Path

from ori_siem.hunt_assisted import Filter, HuntPlanner, HuntRunner, match_filter
from ori_siem.io import load_events
from ori_siem.models import Hypothesis

DATA = Path(__file__).resolve().parents[1] / "data"
NOW = "2026-12-27T12:00:00Z"

EVENT = {
    "event_id": "E-1", "ts": "2026-12-27T09:00:00Z", "dataset": "auth",
    "fields": {"user": "u.maria", "result": "failure", "bytes_out": 50000000, "src_ip": "203.0.113.45"},
}


class HuntTests(unittest.TestCase):
    def test_filter_operators(self):
        self.assertTrue(match_filter(EVENT, Filter("result", "eq", "failure")))
        self.assertTrue(match_filter(EVENT, Filter("user", "contains", "MARIA")))
        self.assertTrue(match_filter(EVENT, Filter("bytes_out", "gte", 1000000)))
        self.assertTrue(match_filter(EVENT, Filter("src_ip", "cidr", "203.0.113.0/24")))
        self.assertTrue(match_filter(EVENT, Filter("user", "regex", r"^u\.[a-z]+$")))
        self.assertFalse(match_filter(EVENT, Filter("result", "eq", "success")))
        self.assertTrue(match_filter(EVENT, Filter("result", "exists")))
        self.assertFalse(match_filter(EVENT, Filter("nao_existe", "exists")))

    def test_regex_guard(self):
        with self.assertRaises(ValueError):
            Filter("user", "regex", "(a+)+")
        with self.assertRaises(ValueError):
            Filter("user", "regex", "a" * 300)
        with self.assertRaises(ValueError):
            Filter("user", "desconhecido", "x")

    def test_technique_inference(self):
        self.assertEqual(HuntPlanner.infer_technique("Falha de autenticacao repetida"), "T1110")
        self.assertEqual(HuntPlanner.infer_technique("varredura de portas"), "T1046")
        self.assertEqual(HuntPlanner.infer_technique("hipotese sem palavra-chave"), "")

    def test_plan_and_runner_confirmed(self):
        planner = HuntPlanner()
        plan = planner.plan(Hypothesis(text="Falha de autenticacao repetida em host critico", window_minutes=240))
        self.assertEqual(plan.technique, "T1110")
        self.assertEqual(len(plan.queries), 3)
        result = HuntRunner(load_events(DATA)).run(plan, NOW)
        self.assertEqual(result.verdict, "confirmado")
        first = result.query_results[0]
        self.assertGreaterEqual(first.groups.get("u.maria", 0), 5)
        self.assertEqual(first.verdict, "confirmado")

    def test_generic_plan_for_unknown_hypothesis(self):
        plan = HuntPlanner().plan(Hypothesis(text="algo sem tecnica mapeada", datasets=["auth"], window_minutes=60))
        self.assertEqual(plan.technique, "n/d")
        self.assertEqual(len(plan.queries), 1)
        self.assertTrue(plan.pitfalls)


if __name__ == "__main__":
    unittest.main()