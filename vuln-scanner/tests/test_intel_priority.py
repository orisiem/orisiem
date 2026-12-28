# tests/test_intel_priority.py
import os
import tempfile
import unittest

from ori_vulnscan.intel import IntelStore
from ori_vulnscan.prioritization import (compute_priority, ssvc_action,
                                        ssvc_from_intel)

DATA = os.path.join(os.path.dirname(__file__), "..", "data", "intel")


class IntelTests(unittest.TestCase):
    def setUp(self):
        self.intel = IntelStore(DATA)

    def test_lookup_apache(self):
        cves = [e["id"] for e in self.intel.cves_for_product("apache_httpd", "2.4.49")]
        self.assertIn("CVE-2021-41773", cves)
        self.assertNotIn("CVE-2021-42013", cves)

    def test_lookup_openssh(self):
        cves = [e["id"] for e in self.intel.cves_for_product("openssh", "8.9p1")]
        self.assertEqual(cves, ["CVE-2024-6387"])

    def test_kev_and_epss(self):
        self.assertTrue(self.intel.is_kev("CVE-2021-41773"))
        self.assertFalse(self.intel.is_kev("CVE-9999-0000"))
        self.assertAlmostEqual(self.intel.epss_for("CVE-2014-0160"), 0.94, places=2)

    def test_import_epss_csv(self):
        store = IntelStore()
        with tempfile.NamedTemporaryFile("w", suffix=".csv", delete=False) as fh:
            fh.write("cve,epss,percentile,date\nCVE-2022-0001,0.55,0.90,2026-12-26\n")
            path = fh.name
        try:
            self.assertEqual(store.load_epss_csv(path), 1)
            self.assertAlmostEqual(store.epss_for("CVE-2022-0001"), 0.55)
        finally:
            os.unlink(path)


class SsvcTests(unittest.TestCase):
    def test_active_exploitation_acts(self):
        self.assertEqual(ssvc_action("active", True, "total"), "Act")
        self.assertEqual(ssvc_action("active", False, "partial"), "Attend")

    def test_poc_branch(self):
        self.assertEqual(ssvc_action("poc", True, "total"), "Act")
        self.assertEqual(ssvc_action("poc", False, "partial"), "Track*")

    def test_none_branch(self):
        self.assertEqual(ssvc_action("none", False, "partial"), "Track")
        self.assertEqual(ssvc_action("none", True, "total"), "Track*")

    def test_mission_impact_escalation(self):
        self.assertEqual(ssvc_action("poc", False, "total", mission_impact="high"), "Act")


class PriorityTests(unittest.TestCase):
    def test_kev_dominates(self):
        score_kev, tier_kev = compute_priority(
            kev=True, cvss=7.5, epss=0.4, ssvc="Act", exposure="internet",
            criticality="high")
        score_plain, tier_plain = compute_priority(
            kev=False, cvss=7.5, epss=0.4, ssvc="Attend", exposure="internet",
            criticality="high")
        self.assertGreater(score_kev, score_plain)
        self.assertEqual(tier_kev, "P0")

    def test_internal_low_risk(self):
        score, tier = compute_priority(
            kev=False, cvss=None, epss=0.0, ssvc="Track", exposure="internal",
            criticality="low")
        self.assertEqual(tier, "P3")
        self.assertLess(score, 25)

    def test_score_capped_at_100(self):
        score, tier = compute_priority(
            kev=True, cvss=10.0, epss=1.0, ssvc="Act", exposure="internet",
            criticality="critical")
        self.assertLessEqual(score, 100.0)
        self.assertEqual(tier, "P0")

    def test_ssvc_from_intel(self):
        self.assertEqual(ssvc_from_intel(True, 8.1), "Act")
        self.assertEqual(ssvc_from_intel(False, 3.1), "Track")


if __name__ == "__main__":
    unittest.main()