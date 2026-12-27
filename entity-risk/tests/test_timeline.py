import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

from ori_siem.models import AnalystNote, ContextEvent, EntityRef, Signal
from ori_siem.pipeline import run_analysis
from ori_siem.timeline_builder import TimelineBuilder, render_text

NOW = datetime(2026, 12, 27, 12, 0, tzinfo=timezone.utc)
DATA = Path(__file__).resolve().parents[1] / "data"


def signal(sid, ts, severity="high", entities=None):
    return Signal(signal_id=sid, ts=ts, title=f"sinal {sid}", severity=severity,
                  entities=entities or [EntityRef("host", "H-1")], rule_id="R-1")


class TimelineTests(unittest.TestCase):
    def test_ordering_and_tie_break(self):
        builder = TimelineBuilder(min_cluster_entries=99)
        doc = builder.build(
            signals=[signal("S-2", NOW), signal("S-1", NOW)],
            events=[ContextEvent("E-1", NOW, "evento", "auth", [EntityRef("host", "H-1")])],
            notes=[AnalystNote("N-1", NOW, "analista", "nota", [EntityRef("host", "H-1")])],
        )
        kinds = [e.kind for e in doc.entries]
        self.assertEqual(kinds, ["signal", "signal", "note", "event"])

    def test_cluster_by_entity_and_window(self):
        builder = TimelineBuilder(link_window_minutes=60, min_cluster_entries=2)
        doc = builder.build(signals=[
            signal("S-1", NOW - timedelta(minutes=90)),
            signal("S-2", NOW - timedelta(minutes=80)),
            signal("S-3", NOW - timedelta(minutes=10), entities=[EntityRef("host", "H-2")]),
        ])
        self.assertEqual(len(doc.clusters), 1)
        self.assertEqual(doc.clusters[0].cluster_id, "C-001")
        self.assertEqual(doc.clusters[0].entity_keys, ["host:H-1"])
        self.assertEqual([e.cluster_id for e in doc.entries if e.entity_keys == ("host:H-1",)], ["C-001", "C-001"])

    def test_gap_detection(self):
        builder = TimelineBuilder(gap_threshold_minutes=720, min_cluster_entries=99)
        doc = builder.build(signals=[
            signal("S-1", NOW - timedelta(hours=20), entities=[EntityRef("host", "H-A")]),
            signal("S-2", NOW, entities=[EntityRef("host", "H-B")]),
        ])
        self.assertEqual(len(doc.gaps), 1)

    def test_low_severity_cluster_filtered(self):
        builder = TimelineBuilder(min_cluster_entries=2)
        doc = builder.build(signals=[
            signal("S-1", NOW - timedelta(minutes=5), severity="low"),
            signal("S-2", NOW, severity="low"),
        ])
        self.assertEqual(doc.clusters, [])

    def test_pipeline_timeline_has_two_clusters(self):
        outcome = run_analysis(DATA, None)
        doc = outcome["timeline"]
        self.assertEqual(len(doc.clusters), 2)
        self.assertTrue(any("cloud_resource:cr-vault-01" in c.entity_keys for c in doc.clusters))
        self.assertIn("C-001", render_text(doc))


if __name__ == "__main__":
    unittest.main()