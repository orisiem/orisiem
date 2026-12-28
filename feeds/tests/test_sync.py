# tests/test_sync.py
import unittest

from ori_feeds import store, sync
from ori_feeds.config import Config
from ori_feeds.httpc import FetchError, FetchResult
from tests import fixtures as fx


class FakeClient:
    """Cliente falso: nenhuma rede real."""

    def __init__(self, responses):
        self.responses = responses
        self.calls = []

    def get(self, url, headers=None, etag=None, last_modified=None, max_bytes=None):
        self.calls.append({"url": url, "headers": headers or {},
                           "etag": etag, "last_modified": last_modified})
        resp = self.responses.get(url)
        if callable(resp):
            resp = resp(headers or {}, etag, last_modified)
        if isinstance(resp, Exception):
            raise resp
        if resp is None:
            raise FetchError(f"sem resposta para {url}")
        return resp


class TestSync(unittest.TestCase):
    def setUp(self):
        self.conn = store.connect(":memory:")
        store.ensure_schema(self.conn)
        self.cfg = Config(db_path=":memory:", total_budget_mb=1.0)
        self.url = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"

    def test_first_run_and_not_modified(self):
        client = FakeClient({self.url: FetchResult(status=200, body=fx.CISA_JSON, etag='"v1"')})
        report = sync.sync_feeds(self.conn, self.cfg, client=client,
                                 feed_ids=["cisa_kev"], now=1_700_000_000)
        res = report.results[0]
        self.assertEqual(res.status, "updated")
        self.assertEqual(res.inserted, 2)
        self.assertEqual(store.total_usage(self.conn).count, 2)
        state = store.get_state(self.conn, "cisa_kev")
        self.assertEqual(state.etag, '"v1"')

        client2 = FakeClient({self.url: FetchResult(status=304, not_modified=True)})
        report2 = sync.sync_feeds(self.conn, self.cfg, client=client2,
                                  feed_ids=["cisa_kev"], now=1_700_000_600)
        self.assertEqual(report2.results[0].status, "not_modified")
        self.assertEqual(client2.calls[0]["etag"], '"v1"')

    def test_error_isolated_per_feed(self):
        client = FakeClient({self.url: FetchError("boom")})
        report = sync.sync_feeds(self.conn, self.cfg, client=client,
                                 feed_ids=["cisa_kev"], now=1_700_000_000)
        self.assertEqual(report.results[0].status, "error")
        self.assertEqual(report.errors, 1)
        state = store.get_state(self.conn, "cisa_kev")
        self.assertEqual(state.consecutive_failures, 1)
        self.assertIn("boom", state.last_error)

    def test_requires_key_is_skipped(self):
        report = sync.sync_feeds(self.conn, self.cfg, client=FakeClient({}),
                                 feed_ids=["urlhaus_recent"], now=1_700_000_000)
        res = report.results[0]
        self.assertEqual(res.status, "skipped")
        self.assertIn("credencial", res.message)

    def test_reference_mode_is_skipped(self):
        report = sync.sync_feeds(self.conn, self.cfg, client=FakeClient({}),
                                 feed_ids=["certbr"], now=1_700_000_000)
        self.assertEqual(report.results[0].status, "skipped")
        self.assertIn("reference", report.results[0].message)

    def test_dry_run_does_not_write(self):
        client = FakeClient({self.url: FetchResult(status=200, body=fx.CISA_JSON)})
        report = sync.sync_feeds(self.conn, self.cfg, client=client,
                                 feed_ids=["cisa_kev"], now=1_700_000_000, dry_run=True)
        self.assertEqual(report.results[0].parsed, 2)
        self.assertEqual(store.total_usage(self.conn).count, 0)

    def test_offline_mode(self):
        cfg = Config(db_path=":memory:", offline=True)
        report = sync.sync_feeds(self.conn, cfg, client=FakeClient({}),
                                 feed_ids=["cisa_kev"], now=1_700_000_000)
        self.assertEqual(report.results[0].status, "skipped")

    def test_ttl_expires_on_next_sync(self):
        client = FakeClient({self.url: FetchResult(status=200, body=fx.CISA_JSON)})
        sync.sync_feeds(self.conn, self.cfg, client=client,
                        feed_ids=["cisa_kev"], now=1_700_000_000)
        self.assertEqual(store.total_usage(self.conn).count, 2)
        # CISA KEV tem TTL de 3650 dias: avançamos além disso
        client2 = FakeClient({self.url: FetchResult(status=304, not_modified=True)})
        report = sync.sync_feeds(self.conn, self.cfg, client=client2,
                                 feed_ids=["cisa_kev"], now=1_700_000_000 + 4000 * 86400)
        self.assertEqual(report.governance.expired_removed, 2)
        self.assertEqual(store.total_usage(self.conn).count, 0)


if __name__ == "__main__":
    unittest.main()