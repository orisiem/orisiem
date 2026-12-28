# tests/test_governance.py
import unittest

from ori_feeds import governance, store
from ori_feeds.models import RawIndicator, make_indicator
from tests import fixtures as fx


def _fill(conn, feed, n, ts=1_700_000_000):
    items = [make_indicator(
        RawIndicator("ip", f"45.155.{i // 250}.{i % 250 + 1}", confidence=60, ttl_days=30),
        feed, ts=ts + i) for i in range(n)]
    store.upsert_indicators(conn, items, now=ts)


class TestGovernance(unittest.TestCase):
    def setUp(self):
        self.conn = store.connect(":memory:")
        store.ensure_schema(self.conn)
        self.feeds = {
            "valioso": fx.feed("valioso", priority=5, reliability=5, max_bytes=10 * 1024 * 1024),
            "barato": fx.feed("barato", priority=1, reliability=2, max_bytes=10 * 1024 * 1024),
        }

    def test_feed_cap(self):
        small = fx.feed("cap", max_bytes=600)
        _fill(self.conn, small, 10)
        before = store.usage_by_feed(self.conn)["cap"].bytes
        self.assertGreater(before, 600)
        pruned = governance.enforce_feed_cap(self.conn, small)
        self.assertGreater(pruned, 0)
        self.assertLessEqual(store.usage_by_feed(self.conn)["cap"].bytes, 600)

    def test_budget_prunes_lowest_value_first(self):
        _fill(self.conn, self.feeds["valioso"], 10)
        _fill(self.conn, self.feeds["barato"], 10)
        total = store.total_usage(self.conn).bytes
        budget = int(total * 0.6)
        report = governance.enforce_budget(self.conn, self.feeds, budget, now=1_700_000_100)
        usage = store.usage_by_feed(self.conn)
        self.assertLessEqual(store.total_usage(self.conn).bytes, budget)
        self.assertEqual(usage["valioso"].count, 10)          # preservado
        self.assertLess(usage["barato"].count, 10)            # podado primeiro
        self.assertIn("barato", report.feeds_pruned)

    def test_ttl_expired_before_budget(self):
        _fill(self.conn, self.feeds["barato"], 5, ts=1_000_000)
        report = governance.enforce_budget(self.conn, self.feeds, 10 * 1024 * 1024,
                                           now=1_000_000 + 40 * 86400)
        self.assertEqual(report.expired_removed, 5)
        self.assertEqual(store.total_usage(self.conn).count, 0)

    def test_usage_report_fields(self):
        _fill(self.conn, self.feeds["valioso"], 3)
        rows = governance.usage_report(self.conn, self.feeds, 1024 * 1024)
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0].feed_id, "valioso")
        self.assertGreater(rows[0].value_score, 0)
        self.assertAlmostEqual(rows[0].share, 1.0, places=3)

    def test_preview_does_not_write(self):
        _fill(self.conn, self.feeds["barato"], 5)
        before = store.total_usage(self.conn).count
        report = governance.preview(self.conn, self.feeds, 100)
        self.assertTrue(report.dry_run)
        self.assertEqual(store.total_usage(self.conn).count, before)