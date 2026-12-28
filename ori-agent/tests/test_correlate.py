"""Testes do motor de correlação local declarativo (XDR leve)."""

from __future__ import annotations

import unittest

from ori_agent.correlate import CorrelationEngine, get_field
from ori_agent.crypto import new_id


def ev(**kwargs):
    base = {
        "event_id": kwargs.pop("event_id", None) or new_id(),
        "host_id": "host_1",
        "category": "edr",
        "module": "edr.process",
        "action": "process_start",
        "process": {"name": "bash", "ppid": 1},
        "user": {"name": "svc"},
    }
    base.update(kwargs)
    return base


def rule_single(**overrides):
    rule = {
        "id": "R1",
        "name": "Processo observado",
        "enabled": True,
        "severity": 6,
        "window_seconds": 60,
        "match": {"all": [{"field": "action", "op": "eq", "value": "process_start"}]},
        "threshold": {"count": 1, "group_by": ["host_id"]},
        "emit": {"action": "signal_raised", "mitre": {"tactic": "TA0002", "technique": "T1059"}},
        "suppress_seconds": 0,
    }
    rule.update(overrides)
    return rule


class FieldAccessTests(unittest.TestCase):
    def test_dotted_access(self) -> None:
        event = {"process": {"name": "bash", "parent": {"name": "sh"}}}
        self.assertEqual(get_field(event, "process.name"), "bash")
        self.assertEqual(get_field(event, "process.parent.name"), "sh")
        self.assertIsNone(get_field(event, "process.missing"))
        self.assertIsNone(get_field(event, "missing.path"))


class CorrelationTests(unittest.TestCase):
    def test_single_event_rule_emits_signal(self) -> None:
        engine = CorrelationEngine()
        engine.configure([rule_single()])
        signals = engine.process(ev(), now=1000.0)
        self.assertEqual(len(signals), 1)
        signal = signals[0]
        self.assertEqual(signal["rule_id"], "R1")
        self.assertEqual(signal["category"], "xdr")
        self.assertEqual(signal["module"], "correlate")
        self.assertEqual(signal["action"], "signal_raised")
        self.assertEqual(signal["severity"], 6)
        self.assertEqual(signal["group_key"], ["host_1"])
        self.assertEqual(signal["mitre"]["technique"], "T1059")
        self.assertEqual(len(signal["matched_event_ids"]), 1)
        self.assertEqual(engine.signals_total, 1)

    def test_threshold_requires_count_within_window(self) -> None:
        engine = CorrelationEngine()
        engine.configure([rule_single(threshold={"count": 3, "group_by": ["host_id", "user.name"]})])
        self.assertEqual(engine.process(ev(), now=1000.0), [])
        self.assertEqual(engine.process(ev(), now=1001.0), [])
        signals = engine.process(ev(), now=1002.0)
        self.assertEqual(len(signals), 1)
        self.assertEqual(len(signals[0]["matched_event_ids"]), 3)

    def test_window_reset_after_signal(self) -> None:
        engine = CorrelationEngine()
        engine.configure([rule_single(threshold={"count": 2, "group_by": ["host_id"]})])
        engine.process(ev(), now=1000.0)
        self.assertEqual(len(engine.process(ev(), now=1001.0)), 1)
        self.assertEqual(engine.process(ev(), now=1002.0), [])

    def test_suppression_blocks_repeat(self) -> None:
        engine = CorrelationEngine()
        engine.configure([rule_single(suppress_seconds=60)])
        self.assertEqual(len(engine.process(ev(), now=1000.0)), 1)
        self.assertEqual(engine.process(ev(), now=1010.0), [])
        self.assertEqual(len(engine.process(ev(), now=1070.0)), 1)

    def test_group_by_separates_hosts(self) -> None:
        engine = CorrelationEngine()
        engine.configure([rule_single(threshold={"count": 2, "group_by": ["host_id"]})])
        engine.process(ev(host_id="host_a"), now=1000.0)
        self.assertEqual(engine.process(ev(host_id="host_b"), now=1001.0), [])
        self.assertEqual(len(engine.process(ev(host_id="host_a"), now=1002.0)), 1)

    def test_sequence_rule_detects_chain(self) -> None:
        rule = {
            "id": "R-SEQ",
            "name": "Interpretador seguido de conexão",
            "enabled": True,
            "severity": 7,
            "window_seconds": 120,
            "match": {"field": "category", "op": "eq", "value": "edr"},
            "sequence": [
                {"step": 1, "field": "action", "op": "eq", "value": "process_start"},
                {
                    "step": 2, "field": "action", "op": "eq", "value": "network_connect",
                    "same_as": ["host_id", "process.ppid"], "within_seconds": 60,
                },
            ],
            "threshold": {"count": 1, "group_by": ["host_id"]},
            "emit": {"action": "signal_raised"},
            "suppress_seconds": 0,
        }
        engine = CorrelationEngine()
        engine.configure([rule])
        self.assertEqual(engine.process(ev(action="process_start"), now=1000.0), [])
        signals = engine.process(
            ev(action="network_connect", process={"name": "curl", "ppid": 1}), now=1005.0
        )
        self.assertEqual(len(signals), 1)
        self.assertEqual(signals[0]["rule_id"], "R-SEQ")

    def test_sequence_respects_within_seconds(self) -> None:
        rule = {
            "id": "R-SEQ", "name": "x", "enabled": True, "severity": 7,
            "window_seconds": 300,
            "match": {"field": "category", "op": "eq", "value": "edr"},
            "sequence": [
                {"step": 1, "field": "action", "op": "eq", "value": "process_start"},
                {
                    "step": 2, "field": "action", "op": "eq", "value": "network_connect",
                    "same_as": ["host_id"], "within_seconds": 10,
                },
            ],
            "threshold": {"count": 1, "group_by": ["host_id"]},
            "emit": {"action": "signal_raised"},
        }
        engine = CorrelationEngine()
        engine.configure([rule])
        engine.process(ev(action="process_start"), now=1000.0)
        self.assertEqual(engine.process(ev(action="network_connect"), now=2000.0), [])

    def test_operators(self) -> None:
        engine = CorrelationEngine()
        rule = rule_single(
            match={
                "all": [
                    {"field": "user.name", "op": "startswith", "value": "sv"},
                    {"field": "process.name", "op": "in", "value": ["bash", "sh"]},
                    {"field": "action", "op": "regex", "value": "^process_.*"},
                    {"field": "severity", "op": "exists", "value": False},
                ]
            }
        )
        engine.configure([rule])
        self.assertEqual(len(engine.process(ev(), now=1000.0)), 1)
        self.assertEqual(engine.process(ev(user={"name": "app"}), now=1001.0), [])

    def test_invalid_regex_does_not_raise(self) -> None:
        engine = CorrelationEngine()
        engine.configure([rule_single(match={"field": "action", "op": "regex", "value": "("})])
        self.assertEqual(engine.process(ev(), now=1000.0), [])

    def test_disabled_rules_are_ignored(self) -> None:
        engine = CorrelationEngine()
        engine.configure([rule_single(enabled=False)])
        self.assertEqual(engine.active_rule_count, 0)
        self.assertEqual(engine.process(ev(), now=1000.0), [])
        engine.configure([rule_single()], enabled=False)
        self.assertEqual(engine.rule_count, 0)
        self.assertEqual(engine.process(ev(), now=1001.0), [])

    def test_window_cap_drops_oldest(self) -> None:
        engine = CorrelationEngine(max_window=5)
        engine.configure([rule_single(enabled=False)])
        for i in range(10):
            engine.process(ev(seq=i), now=1000.0 + i)
        self.assertEqual(engine.window_drops, 5)

    def test_reset_clears_state(self) -> None:
        engine = CorrelationEngine()
        engine.configure([rule_single(threshold={"count": 2, "group_by": ["host_id"]})])
        engine.process(ev(), now=1000.0)
        engine.reset()
        self.assertEqual(engine.process(ev(), now=1001.0), [])


if __name__ == "__main__":
    unittest.main()