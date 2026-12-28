# tests/test_analysis.py
import json
import os
import shutil
import tempfile
import unittest

from ori_dfir import Store
from ori_dfir.evidence import register_evidence
from ori_dfir.ioc import export_cti, extract_iocs, scan_case_events, scan_evidence_text
from ori_dfir.parsers import parse_evidence
from ori_dfir.timeline import build_super_timeline, timeline_stats

TENANT = "tenant-sintetico"

SYSLOG = (
    "Dec 27 06:00:00 web01 sshd[2211]: Accepted password for alice from 203.0.113.7 port 51022 ssh2\n"
    "Dec 27 06:05:00 web01 sshd[2212]: Failed password for invalid user admin from 198.51.100.9 port 40700 ssh2\n"
    "linha sem timestamp\n"
)
CSV_ARTIFACT = (
    "timestamp,entity,action,description\n"
    "2026-12-27T04:10:00Z,alice,browser.visit,Visited http://malicioso.example.net/login from 203.0.113.7\n"
    "2026-12-27T04:12:00Z,alice,download,Downloaded payload SHA-256 "
    "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n"
)
JSON_ARTIFACT = json.dumps({
    "events": [
        {"ts": "2026-12-27T07:00:00+02:00", "usuario": "alice", "evento": "mail.send",
         "detalhe": "Enviou email para contato@parceiro-suspeito.com sobre CVE-2026-12345"},
    ]
})
BODYFILE = (
    "1798344000|/home/alice/payload.sh|12345|100644|1000|1000|128|"
    "1798344000|1798344060|1798343920|1798343700\n"
)


class AnalysisTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="ori_dfir_")
        self.db = Store(os.path.join(self.tmp, "dfir.db"))
        case = self.db.create_case(TENANT, "CASE-002", "Caso sintetico", "teste", "alice")
        self.case_id = case["id"]
        self.db.add_member(TENANT, self.case_id, "alice", "bruno", "analyst")

    def tearDown(self):
        self.db.close()
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _write(self, name, text):
        path = os.path.join(self.tmp, name)
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(text)
        return path

    def _add(self, name, text, source_type="logs", label=None, collected="2026-12-27T06:00:00Z"):
        path = self._write(name, text)
        return register_evidence(
            self.db, tenant_id=TENANT, case_id=self.case_id, actor="bruno", path=path,
            label=label or name, source_type=source_type, origin=f"host:/{name}",
            collector="bruno", collected_at_utc=collected,
        )

    def test_syslog_parser_normalizes_tz_and_keeps_raw(self):
        ev = self._add("auth.log", SYSLOG)
        res = parse_evidence(self.db, tenant_id=TENANT, case_id=self.case_id, actor="bruno",
                             evidence_id=ev["id"], parser_kind="syslog",
                             tz_offset_minutes=-180, default_year=2026)
        self.assertEqual(res["events_inserted"], 2)
        self.assertEqual(res["error_count"], 1)  # linha sem timestamp
        rows = self.db.list_events(self.case_id)
        first = rows[0]
        self.assertEqual(first["timestamp_utc"], "2026-12-27T09:00:00Z")
        self.assertEqual(first["timestamp_raw"], "Dec 27 06:00:00")
        self.assertEqual(first["tz_offset_minutes"], -180)
        self.assertEqual(first["entity"], "alice")
        self.assertEqual(first["action"], "auth.success")
        self.assertEqual(rows[1]["action"], "auth.failure")
        self.assertEqual(rows[1]["entity"], "admin")
        trail_actions = [c["action"] for c in self.db.custody_trail(ev["id"])]
        self.assertIn("analyzed", trail_actions)

    def test_structured_csv_and_json_parsers(self):
        ev_csv = self._add("hist.csv", CSV_ARTIFACT)
        res = parse_evidence(self.db, tenant_id=TENANT, case_id=self.case_id, actor="bruno",
                             evidence_id=ev_csv["id"], parser_kind="structured")
        self.assertEqual(res["events_inserted"], 2)
        ev_json = self._add("mail.json", JSON_ARTIFACT)
        res = parse_evidence(
            self.db, tenant_id=TENANT, case_id=self.case_id, actor="bruno",
            evidence_id=ev_json["id"], parser_kind="structured",
            options={"field_map": {"timestamp": "ts", "entity": "usuario",
                                   "action": "evento", "description": "detalhe"}},
        )
        self.assertEqual(res["events_inserted"], 1)
        ev = [e for e in self.db.list_events(self.case_id) if e["action"] == "mail.send"][0]
        self.assertEqual(ev["timestamp_utc"], "2026-12-27T05:00:00Z")
        self.assertEqual(ev["tz_offset_minutes"], 120)

    def test_bodyfile_parser_emits_macb_events(self):
        ev = self._add("mactime.body", BODYFILE)
        res = parse_evidence(self.db, tenant_id=TENANT, case_id=self.case_id, actor="bruno",
                             evidence_id=ev["id"], parser_kind="bodyfile")
        self.assertEqual(res["events_inserted"], 4)
        actions = sorted(e["action"] for e in self.db.list_events(self.case_id))
        self.assertEqual(actions, ["fs.atime", "fs.crtime", "fs.ctime", "fs.mtime"])

    def test_super_timeline_merges_dedupes_and_filters(self):
        ev_log = self._add("auth.log", SYSLOG)
        parse_evidence(self.db, tenant_id=TENANT, case_id=self.case_id, actor="bruno",
                       evidence_id=ev_log["id"], parser_kind="syslog",
                       tz_offset_minutes=-180, default_year=2026)
        ev_csv = self._add("hist.csv", CSV_ARTIFACT)
        parse_evidence(self.db, tenant_id=TENANT, case_id=self.case_id, actor="bruno",
                       evidence_id=ev_csv["id"], parser_kind="structured")
        # segunda copia do mesmo log -> dedupe
        ev_dup = self._add("auth-copia.log", SYSLOG)
        res_dup = parse_evidence(self.db, tenant_id=TENANT, case_id=self.case_id, actor="bruno",
                                 evidence_id=ev_dup["id"], parser_kind="syslog",
                                 tz_offset_minutes=-180, default_year=2026)
        self.assertEqual(res_dup["events_inserted"], 0)
        self.assertEqual(res_dup["events_duplicated"], 2)

        rows = build_super_timeline(self.db, tenant_id=TENANT, case_id=self.case_id, actor="bruno")
        self.assertEqual(len(rows), 4)
        self.assertEqual([r["timestamp_utc"] for r in rows],
                         sorted(r["timestamp_utc"] for r in rows))
        self.assertEqual(rows[0]["timestamp_utc"], "2026-12-27T04:10:00Z")

        window = build_super_timeline(self.db, tenant_id=TENANT, case_id=self.case_id, actor="bruno",
                                      start_utc="2026-12-27T04:00:00Z", end_utc="2026-12-27T06:00:00Z")
        self.assertEqual(len(window), 2)
        alice = build_super_timeline(self.db, tenant_id=TENANT, case_id=self.case_id, actor="bruno",
                                     entity="ALICE")
        self.assertTrue(all(r["entity"].lower() == "alice" for r in alice))
        self.assertEqual(timeline_stats(rows)["count"], 4)

    def test_ioc_extraction_and_cti_export_with_provenance(self):
        found = extract_iocs(CSV_ARTIFACT + " " + JSON_ARTIFACT)
        self.assertIn("203.0.113.7", found["ipv4"])
        self.assertIn("http://malicioso.example.net/login", found["url"])
        self.assertIn("cve", found)
        self.assertIn("CVE-2026-12345", found["cve"])
        self.assertNotIn("example.net", found.get("domain", set()))  # dominio dentro de URL e ruido

        ev = self._add("hist.csv", CSV_ARTIFACT)
        parse_evidence(self.db, tenant_id=TENANT, case_id=self.case_id, actor="bruno",
                       evidence_id=ev["id"], parser_kind="structured")
        new = scan_case_events(self.db, tenant_id=TENANT, case_id=self.case_id, actor="bruno")
        self.assertGreaterEqual(new, 2)
        scan_evidence_text(self.db, tenant_id=TENANT, case_id=self.case_id, actor="bruno",
                           evidence_id=ev["id"])
        payload = export_cti(self.db, tenant_id=TENANT, case_id=self.case_id, actor="bruno")
        self.assertEqual(payload["schema"], "ori.cti.indicator.v1")
        self.assertEqual(payload["case_code"], "CASE-002")
        self.assertTrue(all("provenance" in i for i in payload["indicators"]))
        ip = [i for i in payload["indicators"] if i["value"] == "203.0.113.7"][0]
        self.assertEqual(ip["provenance"]["evidence_id"], ev["id"])
        self.assertTrue(ip["first_seen_utc"])

    def test_parse_blocked_when_evidence_tampered(self):
        from ori_dfir.errors import IntegrityError

        ev = self._add("auth.log", SYSLOG)
        with open(ev["storage_path"], "a", encoding="utf-8") as fh:
            fh.write("adulterado\n")
        with self.assertRaises(IntegrityError):
            parse_evidence(self.db, tenant_id=TENANT, case_id=self.case_id, actor="bruno",
                           evidence_id=ev["id"], parser_kind="syslog",
                           tz_offset_minutes=-180, default_year=2026)
        self.assertEqual(self.db.custody_trail(ev["id"])[-1]["action"], "analyze_blocked_integrity")


if __name__ == "__main__":
    unittest.main()