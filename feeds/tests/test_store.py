# tests/test_store.py
import sqlite3
import unittest

from ori_feeds import store
from ori_feeds.models import RawIndicator, make_indicator
from tests import fixtures as fx


def _ind(feed_id="f1", itype="ip", value="45.155.205.233", conf=70, ttl=7, ts=1_700_000_000):
    f = fx.feed(feed_id, confidence=conf, ttl_days=ttl)
    return make_indicator(RawIndicator(itype=itype, value=value, confidence=conf, ttl_days=ttl),
                          f, ts=ts)


class TestSchema(unittest.TestCase):
    def setUp(self):
        self.conn = store.connect(":memory:")
        store.ensure_schema(self.conn)

    def test_tables_created(self):
        names = {r[0] for r in self.conn.execute(
            "SELECT name FROM sqlite_master WHERE type IN ('table','view')")}
        self.assertTrue({"cti_indicators", "ori_feed_state", "ori_feed_sources",
                         "ori_feed_allowlist", "ori_cti_dedup"}.issubset(names))

    def test_idempotent(self):
        store.ensure_schema(self.conn)  # não deve falhar na segunda vez
        store.ensure_schema(self.conn)

    def test_coexistence_with_existing_cti_table(self):
        conn = sqlite3.connect(":memory:")
        conn.execute("CREATE TABLE cti_indicators (itype TEXT, value TEXT, feed_id TEXT)")
        conn.execute("INSERT INTO cti_indicators (itype, value, feed_id) VALUES ('ip','9.9.9.9',NULL)")
        conn.commit()
        store.ensure_schema(conn)
        cols = {r[1] for r in conn.execute("PRAGMA table_info(cti_indicators)")}
        for col in ("of_key", "expires_at", "confidence", "of_bytes", "of_source"):
            self.assertIn(col, cols)
        self.assertEqual(conn.execute("SELECT COUNT(*) FROM cti_indicators").fetchone()[0], 1)


class TestUpsert(unittest.TestCase):
    def setUp(self):
        self.conn = store.connect(":memory:")
        store.ensure_schema(self.conn)

    def test_insert_then_merge(self):
        stats = store.upsert_indicators(self.conn, [_ind(conf=70, ttl=7, ts=1_700_000_000)])
        self.assertEqual(stats.inserted, 1)
        stats = store.upsert_indicators(self.conn, [_ind(conf=95, ttl=10, ts=1_700_100_000)])
        self.assertEqual(stats.updated, 1)
        row = self.conn.execute("SELECT * FROM cti_indicators").fetchone()
        self.assertEqual(row["confidence"], 95)
        self.assertEqual(row["first_seen"], 1_700_000_000)
        self.assertEqual(row["last_seen"], 1_700_100_000)

    def test_expire(self):
        store.upsert_indicators(self.conn, [
            _ind(value="45.155.205.233", ttl=1, ts=1_000_000),
            _ind(value="91.92.109.43", ttl=3650, ts=1_000_000),
        ])
        removed = store.expire(self.conn, now=1_000_000 + 3 * 86400)
        self.assertEqual(removed, 1)
        self.assertEqual(store.total_usage(self.conn).count, 1)

    def test_usage_and_oldest_deletion(self):
        items = [_ind(value=f"45.155.205.{i}", conf=50 + i, ts=1_700_000_000 + i) for i in range(1, 6)]
        store.upsert_indicators(self.conn, items)
        usage = store.usage_by_feed(self.conn)["f1"]
        self.assertEqual(usage.count, 5)
        self.assertGreater(usage.bytes, 0)
        deleted = store.delete_feed_oldest(self.conn, "f1", 2)
        self.assertEqual(deleted, 2)
        remaining = [r["value"] for r in self.conn.execute("SELECT value FROM cti_indicators")]
        self.assertEqual(sorted(remaining), ["45.155.205.3", "45.155.205.4", "45.155.205.5"])

    def test_dedup_view_two_feeds(self):
        store.upsert_indicators(self.conn, [_ind("f1", value="45.155.205.233", conf=70)])
        store.upsert_indicators(self.conn, [_ind("f2", value="45.155.205.233", conf=90)])
        rows = list(self.conn.execute("SELECT * FROM ori_cti_dedup"))
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["feed_count"], 2)
        self.assertEqual(rows[0]["confidence"], 90)

    def test_state_roundtrip(self):
        st = store.get_state(self.conn, "f1")
        st.etag = '"abc"'
        st.last_success_ts = 123
        st.cursor = "next-1"
        st.last_counts = {"inserted": 3}
        store.save_state(self.conn, st)
        again = store.get_state(self.conn, "f1")
        self.assertEqual(again.etag, '"abc"')
        self.assertEqual(again.cursor, "next-1")
        self.assertEqual(again.last_counts["inserted"], 3)

    def test_allowlist_db(self):
        self.assertTrue(store.allowlist_add(self.conn, "*.gov.br", "nacional"))
        self.assertFalse(store.allowlist_add(self.conn, "*.gov.br"))
        self.assertEqual(store.allowlist_patterns(self.conn), ["*.gov.br"])
        self.assertTrue(store.allowlist_remove(self.conn, "*.gov.br"))
        self.assertEqual(store.allowlist_patterns(self.conn), [])