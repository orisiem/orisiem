# tests/test_report_findings.py
import os
import shutil
import tempfile
import unittest

from ori_dfir import Store
from ori_dfir.acquisition import complete_plan_item, create_plan, plan_template
from ori_dfir.errors import PermissionDenied, ValidationError
from ori_dfir.evidence import register_evidence
from ori_dfir.findings import add_annotation, create_finding, review_finding
from ori_dfir.parsers import parse_evidence
from ori_dfir.report import approve_report, check_report_integrity, create_report_draft, issue_report

TENANT = "tenant-sintetico"
TENANT_B = "outro-tenant"
SYSLOG = (
    "Dec 27 06:00:00 web01 sshd[2211]: Accepted password for alice from 203.0.113.7 port 51022 ssh2\n"
)


class ReportAndFindingsTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="ori_dfir_")
        self.db = Store(os.path.join(self.tmp, "dfir.db"))
        case = self.db.create_case(TENANT, "CASE-003", "Incidente sintetico",
                                   "acesso remoto suspeito", "alice")
        self.case_id = case["id"]
        self.db.add_member(TENANT, self.case_id, "alice", "bruno", "analyst")
        self.db.add_member(TENANT, self.case_id, "alice", "carla", "reviewer")
        self.db.add_member(TENANT, self.case_id, "alice", "diego", "readonly")

        self.ev_path = os.path.join(self.tmp, "auth.log")
        with open(self.ev_path, "w", encoding="utf-8") as fh:
            fh.write(SYSLOG)
        self.ev = register_evidence(
            self.db, tenant_id=TENANT, case_id=self.case_id, actor="bruno", path=self.ev_path,
            label="auth.log", source_type="logs", origin="web01:/var/log/auth.log",
            collector="bruno", collected_at_utc="2026-12-27T06:00:00Z",
        )
        parse_evidence(self.db, tenant_id=TENANT, case_id=self.case_id, actor="bruno",
                       evidence_id=self.ev["id"], parser_kind="syslog",
                       tz_offset_minutes=-180, default_year=2026)
        self.event = self.db.list_events(self.case_id)[0]

    def tearDown(self):
        self.db.close()
        shutil.rmtree(self.tmp, ignore_errors=True)

    # ------------------------- planos de aquisicao -------------------------
    def test_acquisition_plan_checklist(self):
        tpl = plan_template("memory")
        self.assertTrue(all(i["done"] is False for i in tpl["checklist"]))
        plan = create_plan(self.db, tenant_id=TENANT, case_id=self.case_id, actor="bruno",
                           source_type="memory", method="captura de RAM documentada")
        self.assertEqual(plan["status"], "open")
        self.assertTrue(all(not i["done"] for i in plan["checklist"]))
        updated = complete_plan_item(self.db, tenant_id=TENANT, case_id=self.case_id, actor="bruno",
                                     plan_id=plan["id"], item_key="authorization", note="ordem 7/2026")
        self.assertEqual(sum(1 for i in updated["checklist"] if i["done"]), 1)
        with self.assertRaises(Exception):
            complete_plan_item(self.db, tenant_id=TENANT, case_id=self.case_id, actor="bruno",
                               plan_id=plan["id"], item_key="inexistente")

    # ------------------------- achados citados -------------------------
    def test_finding_requires_citation_and_records_provenance(self):
        with self.assertRaises(ValidationError):
            create_finding(self.db, tenant_id=TENANT, case_id=self.case_id, actor="bruno",
                           title="Acesso remoto", severity="high", description="desc", citations=[])
        finding = create_finding(
            self.db, tenant_id=TENANT, case_id=self.case_id, actor="bruno",
            title="Acesso remoto bem-sucedido de IP externo", severity="high",
            description="Login aceito para alice a partir de 203.0.113.7.",
            citations=[{"evidence_id": self.ev["id"], "event_id": self.event["id"],
                        "note": "linha de aceite do sshd"}],
        )
        self.assertEqual(len(finding["citations"]), 1)
        cite = finding["citations"][0]
        self.assertEqual(cite["evidence_id"], self.ev["id"])
        self.assertEqual(cite["event_id"], self.event["id"])
        self.assertEqual(cite["artifact_id"], self.event["artifact_id"])
        self.assertEqual(cite["timestamp_utc"], "2026-12-27T09:00:00Z")

    def test_finding_citation_must_match_event_evidence(self):
        with self.assertRaises(ValidationError):
            create_finding(self.db, tenant_id=TENANT, case_id=self.case_id, actor="bruno",
                           title="x", severity="low", description="y",
                           citations=[{"evidence_id": "EV-CASE-003-9999",
                                       "event_id": self.event["id"]}])

    def test_finding_review_segregation(self):
        finding = create_finding(self.db, tenant_id=TENANT, case_id=self.case_id, actor="bruno",
                                 title="Achado", severity="medium", description="desc",
                                 citations=[{"evidence_id": self.ev["id"], "event_id": self.event["id"]}])
        with self.assertRaises(PermissionDenied):
            review_finding(self.db, tenant_id=TENANT, case_id=self.case_id, actor="bruno",
                           finding_id=finding["id"], decision="accepted")
        reviewed = review_finding(self.db, tenant_id=TENANT, case_id=self.case_id, actor="carla",
                                  finding_id=finding["id"], decision="accepted", note="ok")
        self.assertEqual(reviewed["status"], "accepted")

    def test_annotation_requires_case_entity(self):
        aid = add_annotation(self.db, tenant_id=TENANT, case_id=self.case_id, actor="diego",
                             text="nota do revisor", evidence_id=self.ev["id"],
                             event_id=self.event["id"])
        self.assertIsInstance(aid, int)

    # ------------------------- relatorio e aprovacao -------------------------
    def test_report_workflow_requires_human_approval(self):
        create_finding(self.db, tenant_id=TENANT, case_id=self.case_id, actor="bruno",
                       title="Acesso remoto bem-sucedido", severity="high",
                       description="Login aceito para alice a partir de 203.0.113.7.",
                       citations=[{"evidence_id": self.ev["id"], "event_id": self.event["id"]}])
        draft = create_report_draft(
            self.db, tenant_id=TENANT, case_id=self.case_id, actor="bruno",
            summary="Resumo sintetico do incidente.", methodology="Parsers originais sobre artefatos.",
            conclusions="Conexao remota aceita deve ser tratada como comprometimento.",
        )
        self.assertEqual(draft["status"], "draft")
        self.assertIn("CASE-003", draft["html"])
        self.assertIn("Acesso remoto bem-sucedido", draft["html"])
        self.assertIn(self.ev["sha256"], draft["html"])

        with self.assertRaises(ValidationError):
            issue_report(self.db, tenant_id=TENANT, case_id=self.case_id, actor="carla",
                         report_id=draft["report_id"])  # ainda nao aprovado

        with self.assertRaises(PermissionDenied):
            approve_report(self.db, tenant_id=TENANT, case_id=self.case_id, actor="bruno",
                           report_id=draft["report_id"])  # analista nao aprova

        with self.assertRaises(PermissionDenied):
            approve_report(self.db, tenant_id=TENANT, case_id=self.case_id, actor="alice",
                           report_id=draft["report_id"])  # autor do rascunho nao aprova

        approved = approve_report(self.db, tenant_id=TENANT, case_id=self.case_id, actor="carla",
                                  report_id=draft["report_id"], notes="revisado")
        self.assertEqual(approved["status"], "approved")
        self.assertEqual(approved["approved_by"], "carla")

        issued = issue_report(self.db, tenant_id=TENANT, case_id=self.case_id, actor="carla",
                              report_id=draft["report_id"])
        self.assertEqual(issued["status"], "issued")
        self.assertIsNotNone(issued["issued_at_utc"])
        rep = self.db.get_report(self.case_id, draft["report_id"])
        self.assertTrue(check_report_integrity(rep))

    # ------------------------- governanca multi-tenant -------------------------
    def test_tenant_isolation_and_rbac(self):
        other = self.db.create_case(TENANT_B, "CASE-003", "Outro tenant", "x", "zoe")
        self.assertEqual(other["tenant_id"], TENANT_B)
        with self.assertRaises(Exception):
            self.db.get_case(TENANT, other["id"])
        with self.assertRaises(PermissionDenied):
            register_evidence(self.db, tenant_id=TENANT, case_id=self.case_id, actor="diego",
                              path=self.ev_path, label="x", source_type="logs", origin="o",
                              collector="diego", collected_at_utc="2026-12-27T06:00:00Z")
        with self.assertRaises(PermissionDenied):
            issue_report(self.db, tenant_id=TENANT, case_id=self.case_id, actor="diego",
                         report_id=1)


if __name__ == "__main__":
    unittest.main()