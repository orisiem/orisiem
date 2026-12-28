# tests/test_parsers.py
import unittest

from ori_feeds import connectors
from ori_feeds.connectors import ParseError, build_url
from tests import fixtures as fx


class TestJsonParser(unittest.TestCase):
    def test_cisa_kev(self):
        f = fx.feed("cisa", fmt="json", parser={
            "items_path": "vulnerabilities", "value_path": "cveID", "itype": "cve",
            "tags_paths": ["vendorProject", "product"], "ttl_days": 3650, "confidence": 95})
        items, stats = connectors.parse_json(f, fx.CISA_JSON)
        self.assertEqual(stats.seen, 3)
        self.assertEqual(stats.parsed, 2)
        self.assertEqual(stats.invalid, 1)
        self.assertEqual([i.value for i in items], ["CVE-2021-44228", "CVE-2023-34362"])
        self.assertIn("Apache", items[0].tags)
        self.assertEqual(items[0].itype, "cve")


class TestCsvParser(unittest.TestCase):
    def test_urlhaus(self):
        f = fx.feed("urlhaus", fmt="csv", parser={
            "comment": "#", "delimiter": ",", "value_column": "url", "itype": "url",
            "tags_columns": ["threat", "tags"], "ttl_days": 3, "confidence": 90})
        items, stats = connectors.parse_csv(f, fx.URLHAUS_CSV)
        self.assertEqual(stats.seen, 3)
        self.assertEqual(stats.parsed, 2)
        self.assertEqual(stats.invalid, 1)
        self.assertEqual(items[0].value, "http://mal.example.com/a.exe")
        self.assertIn("malware_download", items[0].tags)
        self.assertIn("emotet", items[0].tags)

    def test_missing_column_raises(self):
        f = fx.feed("x", fmt="csv", parser={"value_column": "nao_existe"})
        with self.assertRaises(ParseError):
            connectors.parse_csv(f, fx.URLHAUS_CSV)


class TestTextParser(unittest.TestCase):
    def test_ip_list(self):
        f = fx.feed("feodo", fmt="text", parser={"itype": "ip", "comment": "#", "ttl_days": 5})
        items, stats = connectors.parse_text(f, fx.TEXT_IPS)
        self.assertEqual(stats.seen, 3)
        self.assertEqual(stats.parsed, 2)
        self.assertEqual(stats.invalid, 1)
        self.assertEqual(items[1].value, "91.92.109.43")  # comentário inline removido

    def test_auto_type(self):
        payload = b"1.2.3.0/24\nbad.example.com\nhttp://x.example.com/a\n"
        f = fx.feed("auto", fmt="text", parser={"itype": "auto"})
        items, stats = connectors.parse_text(f, payload)
        self.assertEqual(stats.parsed, 3)
        self.assertEqual([i.itype for i in items], ["cidr", "domain", "url"])


class TestMispParser(unittest.TestCase):
    def test_attributes(self):
        f = fx.feed("misp", fmt="misp", parser={"ttl_days": 30, "confidence": 70})
        items, stats = connectors.parse_misp(f, fx.MISP_JSON)
        self.assertEqual(stats.seen, 6)
        self.assertEqual(stats.parsed, 4)
        self.assertEqual(stats.invalid, 2)  # to_ids False + tipo comment
        types = sorted(i.itype for i in items)
        self.assertEqual(types, ["domain", "ip", "sha256", "url"])
        self.assertIn("osint", items[0].tags)


class TestStixParser(unittest.TestCase):
    def test_objects(self):
        f = fx.feed("stix", fmt="stix", parser={"ttl_days": 14, "confidence": 60})
        items, stats = connectors.parse_stix(f, fx.STIX_JSON)
        self.assertEqual(stats.parsed, 3)
        self.assertEqual(sorted(i.itype for i in items), ["domain", "ip", "sha256"])
        self.assertEqual(items[0].confidence, 85)


class TestBuildUrl(unittest.TestCase):
    def test_delta_window(self):
        f = fx.feed("nvd", fmt="json", url="https://nvd.example/api?start={start}&end={end}",
                    parser={"window_days": 3})
        state = type("S", (), {"last_success_ts": 1_700_000_000, "cursor": ""})()
        url = build_url(f, state, now=1_700_200_000)
        self.assertIn("start=", url)
        self.assertIn("end=", url)
        self.assertIn("2023-11", url)  # 1_700_000_000 -> nov/2023

    def test_cursor(self):
        f = fx.feed("t", fmt="json", url="https://x.example/o?next={cursor}")
        state = type("S", (), {"last_success_ts": 0, "cursor": "abc123"})()
        self.assertIn("next=abc123", build_url(f, state))

    def test_unsupported_format(self):
        f = fx.feed("ref", fmt="reference")
        with self.assertRaises(ParseError):
            connectors.parse_payload(f, b"")