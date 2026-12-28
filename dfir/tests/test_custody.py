# tests/test_custody.py
import hashlib
import os
import shutil
import sqlite3
import tempfile
import unittest

from ori_dfir import Store
from ori_dfir.evidence import (
    create_working_copy, get_custody_trail, register_evidence,
    release_legal_hold, set_legal_hold, verify_evidence,
)
from ori_dfir.errors import IntegrityError, PermissionDenied

TENANT = "tenant-sintetico"
AUTH_LOG = (
    "Dec 27 06:00:00 web01 sshd[2211]: Accepted password for alice from 203.0.113.7 port 51022 ssh2\n"
    "Dec 27 06:01:10 web01 sshd[2212]: Failed password for invalid user admin from 198.51.100.9 port 40700 ssh2\n"
)


class CustodyTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="ori_dfir_")
        self.db = Store(os.path.join(self.tmp, "dfir.db"))
        case = self.db.create_case(TENANT, "CASE-001", "Caso sintetico", "teste", "alice")
        self.case_id = case["id"]
        self.db.add_member(TENANT, self.case_id, "alice", "bruno", "analyst")
        self.db.add_member(TENANT, self.case_id, "alice", "carla", "reviewer")
        self.db.add_member(TENANT, self.case_id, "alice", "diego", "readonly")
        self.ev_path = os.path.join(self.tmp, "auth.log")
        with open(self.ev_path, "w", encoding="utf-8") as fh:
            fh.write(AUTH_LOG)

    def tearDown(self):
        self.db.close()
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _register(self, actor="bruno"):
        return register_evidence(
            self.db, tenant_id=TENANT, case_id=self.case_id, actor=actor, path=self.ev_path,
            label="auth.log", source_type="logs", origin="web01:/var/log/auth.log",
            collector="bruno", collected_at_utc="2026-12-27T06:00:00Z",
        )

    def test_hash_at_registration_and_custody_chain(self):
        rec = self._register()
        expected = hashlib.sha256(AUTH_LOG.encode("utf-8")).hexdigest()
        self.assertEqual(rec["sha256"], expected)
        self.assertEqual(rec["size_bytes"], len(AUTH_LOG.encode("utf-8")))
        trail = self.db.custody_trail(rec["id"])
        self.assertEqual(len(trail), 1)
        self.assertEqual(trail[0]["seq"], 1)
        self.assertEqual(trail[0]["action"], "registered")
        self.assertTrue(self.db.verify_custody_chain(rec["id"])[0])

    def test_reverify_ok_and_mismatch(self):
        rec = self._register()
        res = verify_evidence(self.db, tenant_id=TENANT, case_id=self.case_id,
                              actor="bruno", evidence_id=rec["id"], reason="conferencia")
        self.assertTrue(res["match"])
        self.assertEqual(self.db.custody_trail(rec["id"])[-1]["action"], "verified_ok")
        with open(self.ev_path, "a", encoding="utf-8") as fh:
            fh.write("linha adulterada\n")
        with self.assertRaises(IntegrityError):
            verify_evidence(self.db, tenant_id=TENANT, case_id=self.case_id,
                            actor="bruno", evidence_id=rec["id"], reason="pos-analise")
        self.assertEqual(self.db.custody_trail(rec["id"])[-1]["action"], "verified_mismatch")
        self.assertTrue(self.db.verify_custody_chain(rec["id"])[0])

    def test_custody_is_append_only(self):
        rec = self._register()
        with self.assertRaises(sqlite3.IntegrityError):
            self.db.conn.execute("UPDATE custody SET actor='x' WHERE evidence_id=?", (rec["id"],))
        with self.assertRaises(sqlite3.IntegrityError):
            self.db.conn.execute("DELETE FROM custody WHERE evidence_id=?", (rec["id"],))
        with self.assertRaises(sqlite3.IntegrityError):
            self.db.conn.execute("DELETE FROM audit_log")
        self.assertTrue(self.db.verify_audit_chain()[0])

    def test_rbac_readonly_cannot_register(self):
        with self.assertRaises(PermissionDenied):
            self._register(actor="diego")

    def test_working_copy_marked_and_original_untouched(self):
        rec = self._register()
        copy = create_working_copy(self.db, tenant_id=TENANT, case_id=self.case_id,
                                   actor="bruno", evidence_id=rec["id"],
                                   dest_dir=os.path.join(self.tmp, "work"))
        self.assertTrue(copy["is_working_copy"])
        self.assertEqual(copy["parent_evidence_id"], rec["id"])
        self.assertEqual(copy["sha256"], rec["sha256"])
        self.assertEqual(self.db.custody_trail(rec["id"])[-1]["action"], "working_copy_issued")
        res = verify_evidence(self.db, tenant_id=TENANT, case_id=self.case_id,
                              actor="bruno", evidence_id=rec["id"], reason="pos-copia")
        self.assertTrue(res["match"])

    def test_legal_hold_requires_lead(self):
        case = set_legal_hold(self.db, tenant_id=TENANT, case_id=self.case_id,
                              actor="alice", reason="ordem interna 42/2026")
        self.assertEqual(case["legal_hold"], 1)
        with self.assertRaises(PermissionDenied):
            set_legal_hold(self.db, tenant_id=TENANT, case_id=self.case_id,
                           actor="bruno", reason="tentativa")
        case = release_legal_hold(self.db, tenant_id=TENANT, case_id=self.case_id,
                                  actor="alice", reason="encerramento")
        self.assertEqual(case["legal_hold"], 0)

    def test_custody_trail_reports_chain_validity(self):
        rec = self._register()
        verify_evidence(self.db, tenant_id=TENANT, case_id=self.case_id,
                        actor="bruno", evidence_id=rec["id"])
        info = get_custody_trail(self.db, tenant_id=TENANT, case_id=self.case_id,
                                 actor="diego", evidence_id=rec["id"])
        self.assertTrue(info["chain_valid"])
        self.assertEqual(len(info["entries"]), 2)


if __name__ == "__main__":
    unittest.main()