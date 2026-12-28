# tests/test_quality.py
import unittest

from ori_feeds import quality
from ori_feeds.models import Indicator, RawIndicator, normalize, guess_type, now
from tests import fixtures as fx


class TestNormalize(unittest.TestCase):
    def test_variants(self):
        self.assertEqual(normalize("ip", "[45.155.205.233]"), ("ip", "45.155.205.233"))
        self.assertEqual(normalize("domain", "MAL.Example.COM."), ("domain", "mal.example.com"))
        self.assertEqual(normalize("url", "HTTP://Bad.Example.COM/A"),
                         ("url", "http://bad.example.com/A"))
        self.assertEqual(normalize("ip:port", "45.155.205.233"), ("ip", "45.155.205.233"))
        self.assertIsNone(normalize("md5", "xyz"))
        self.assertIsNone(normalize("cve", "CVE-21-1"))
        self.assertEqual(normalize("cve", "cve-2021-44228"), ("cve", "CVE-2021-44228"))

    def test_guess(self):
        self.assertEqual(guess_type("1.2.3.0/24"), "cidr")
        self.assertEqual(guess_type("a" * 64), "sha256")
        self.assertEqual(guess_type("bad.example.com"), "domain")
        self.assertIsNone(guess_type("texto qualquer"))


class TestAllowlist(unittest.TestCase):
    def test_patterns(self):
        al = quality.Allowlist(quality.DEFAULT_ALLOWLIST + ("re:^mail\\..*",))
        self.assertIsNotNone(al.match("ip", "192.168.1.5"))
        self.assertIsNotNone(al.match("domain", "servidor.local"))
        self.assertIsNotNone(al.match("domain", "mail.example.org"))
        self.assertIsNone(al.match("domain", "mal.example.com"))
        self.assertIsNotNone(al.match("cidr", "10.1.0.0/16"))

    def test_url_host(self):
        al = quality.Allowlist(["*.gov.br"])
        self.assertIsNotNone(al.match("url", "http://www.gov.br/x"))
        self.assertIsNone(al.match("url", "http://www.gov.br.evil.com/x"))


class TestBogons(unittest.TestCase):
    def test_ip(self):
        self.assertTrue(quality.is_bogon_ip("192.168.1.5"))
        self.assertTrue(quality.is_bogon_ip("127.0.0.1"))
        self.assertFalse(quality.is_bogon_ip("45.155.205.233"))

    def test_cidr(self):
        self.assertTrue(quality.is_bogon_cidr("10.0.0.0/8"))
        self.assertFalse(quality.is_bogon_cidr("45.155.0.0/16"))

    def test_domain(self):
        self.assertTrue(quality.is_bogon_domain("intranet"))
        self.assertTrue(quality.is_bogon_domain("host.local"))
        self.assertFalse(quality.is_bogon_domain("bad.example.com"))


class TestPrepareBatch(unittest.TestCase):
    def test_filters_and_confidence_cap(self):
        f = fx.feed("low", confidence=90, reliability=1, ttl_days=7)
        raws = [
            RawIndicator("ip", "45.155.205.233"),
            RawIndicator("ip", "192.168.1.5"),      # bogon
            RawIndicator("ip", "127.0.0.1"),        # bogon
            RawIndicator("domain", "servidor.local"),  # bogon
            RawIndicator("domain", "bad.example.com"),
        ]
        items, stats = quality.prepare_batch(raws, f, None, now=1_700_000_000)
        self.assertEqual(stats.received, 5)
        self.assertEqual(stats.bogon, 3)
        self.assertEqual(stats.accepted, 2)
        self.assertTrue(all(i.confidence == 60 for i in items))  # teto por confiabilidade

    def test_allowlist_and_expired(self):
        f = fx.feed("t", ttl_days=1)
        ts = now()
        raws = [
            RawIndicator("domain", "portal.gov.br"),
            RawIndicator("ip", "45.155.205.233", last_seen=ts - 10 * 86400, ttl_days=1),
        ]
        al = quality.Allowlist(["*.gov.br"])
        items, stats = quality.prepare_batch(raws, f, al, now=ts)
        self.assertEqual(stats.allowlisted, 1)
        self.assertEqual(stats.expired, 1)
        self.assertEqual(stats.accepted, 0)

    def test_dedupe_in_batch(self):
        f = fx.feed("t")
        raws = [
            RawIndicator("ip", "45.155.205.233", confidence=70, ttl_days=3, tags=("a",)),
            RawIndicator("ip", "45.155.205.233", confidence=90, ttl_days=7, tags=("b",)),
        ]
        items, stats = quality.prepare_batch(raws, f, None, now=1_700_000_000)
        self.assertEqual(len(items), 1)
        self.assertEqual(stats.duplicates, 1)
        self.assertEqual(items[0].confidence, 90)
        self.assertEqual(set(items[0].tags), {"a", "b"})