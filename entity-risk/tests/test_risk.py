import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

from ori_siem.models import Entity, EntityRef, Signal
from ori_siem.pipeline import run_analysis
from ori_siem.risk_engine import RiskConfig, RiskEngine, band_for

NOW = datetime(2026, 12, 27, 12, 0, tzinfo=timezone.utc)
DATA = Path(__file__).resolve().parents[1] / "data"


def make_signal(sid="S-1", ts=None, severity="high", confidence=1.0, tactic="", entities=None, rule="R-1"):
    return Signal(
        signal_id=sid, ts=ts or NOW, title="teste", severity=severity,
        entities=entities or [EntityRef("host", "H-1")], rule_id=rule,
        mitre_tactic=tactic, confidence=confidence, weight=1.0,
    )


class RiskTests(unittest.TestCase):
    def test_band_thresholds(self):
        self.assertEqual(band_for(0), "low")
        self.assertEqual(band_for(19.9), "low")
        self.assertEqual(band_for(20), "medium")
        self.assertEqual(band_for(45), "high")
        self.assertEqual(band_for(70), "critical")
        self.assertEqual(band_for(100), "critical")

    def test_half_life_decay(self):
        config = RiskConfig(half_life_hours=10.0)
        engine = RiskEngine(config=config)
        signal = make_signal(ts=NOW - timedelta(hours=10))
        result = engine.assess([signal], NOW)[0]
        self.assertAlmostEqual(result.contributions[0].decay, 0.5, places=6)
        self.assertAlmostEqual(result.contributions[0].effective, 0.8 * 0.5, places=6)

    def test_saturation_monotonic_and_bounded(self):
        engine = RiskEngine()
        one = engine.assess([make_signal("S-1")], NOW)[0].score
        two = engine.assess([make_signal("S-1"), make_signal("S-2", rule="R-2")], NOW)[0].score
        many = engine.assess([make_signal(f"S-{i}", rule=f"R-{i}") for i in range(40)], NOW)[0].score
        self.assertLess(one, two)
        self.assertLess(two, many)
        self.assertLess(many, 100.0)

    def test_burst_damping_reduces_raw(self):
        engine = RiskEngine()
        single = engine.assess([make_signal("S-1")], NOW)[0].own_raw
        burst = engine.assess(
            [make_signal(f"S-{i}", ts=NOW - timedelta(minutes=i), rule="R-1") for i in range(5)], NOW
        )[0].own_raw
        self.assertLess(burst, 5 * single)
        self.assertGreater(burst, single)

    def test_propagation(self):
        entities = {
            "host:H-1": Entity("host", "H-1", criticality="standard"),
            "user:U-1": Entity("user", "U-1", criticality="standard"),
        }
        relations = {"host:H-1": [("user:U-1", 0.5)]}
        engine = RiskEngine(entities=entities, relations=relations)
        results = {a.entity.key: a for a in engine.assess([make_signal()], NOW)}
        user = results["user:U-1"]
        self.assertGreater(user.propagated_raw, 0.0)
        self.assertEqual(user.propagated_from[0][0], "host:H-1")
        self.assertGreater(user.score, 0.0)

    def test_exclusion_requires_approver(self):
        engine = RiskEngine()
        with self.assertRaises(ValueError):
            engine.exclude_signal("S-1", "")
        engine.exclude_signal("S-1", "analista.soc")
        self.assertEqual(engine.assess([make_signal("S-1")], NOW), [])

    def test_determinism(self):
        engine = RiskEngine()
        signals = [make_signal("S-1"), make_signal("S-2", rule="R-2")]
        first = [a.to_dict() for a in engine.assess(signals, NOW)]
        second = [a.to_dict() for a in engine.assess(list(reversed(signals)), NOW)]
        self.assertEqual(first, second)

    def test_pipeline_snapshot(self):
        outcome = run_analysis(DATA, None)
        top = outcome["assessments"][0]
        self.assertEqual(top.entity.key, "host:H-0142")
        self.assertEqual(top.band, "critical")
        bands = {a.entity.key: a.band for a in outcome["assessments"]}
        self.assertEqual(bands["user:u.maria"], "critical")
        self.assertEqual(bands["user:u.joao"], "low")


if __name__ == "__main__":
    unittest.main()