"""Testes de mitigacao (sem patch) e da visao de governanca por tenant."""
import datetime as dt
import tempfile
import unittest

from ori_vulnfix.governance import GovernanceError, GovernanceService
from ori_vulnfix.mitigation import MitigationError, MitigationService
from ori_vulnfix.models import UTC, iso
from ori_vulnfix.rbac import AccessDenied
from tests.fixtures import NOW, TENANT, TENANT_B, make_store


def _mit_kwargs(**kw):
    base = dict(finding_ids=["fnd_leg"], host="10.0.0.9", tipo="bloquear_porta",
                description="Bloquear porta 23 no firewall do host",
                justification="Sem patch publicado; risco mitigado por restricao de rede",
                actor="ops", role="operator", now=NOW)
    base.update(kw)
    return base


class MitigationTests(unittest.TestCase):
    def setUp(self):
        self.store = make_store(tempfile.mkdtemp())
        self.calls = []

        def updater(tenant_id, finding_id, status, detail):
            self.calls.append((finding_id, status, dict(detail or {})))
            return True

        self.service = MitigationService(self.store, clock=lambda: NOW,
                                         finding_updater=updater)

    def tearDown(self):
        self.store.close()

    def _create(self, **kw):
        return self.service.create(TENANT, **_mit_kwargs(**kw))

    def test_requires_justification(self):
        with self.assertRaises(MitigationError):
            self._create(justification="curto")

    def test_rejects_invalid_type(self):
        with self.assertRaises(MitigationError):
            self._create(tipo="invalido")

    def test_validates_deadline(self):
        with self.assertRaises(MitigationError):
            self._create(expires_days=0)
        with self.assertRaises(MitigationError):
            self._create(expires_days=999)
        past = iso(NOW - dt.timedelta(days=1))
        with self.assertRaises(MitigationError):
            self._create(expires_at=past)

    def test_create_defaults(self):
        doc = self._create()
        self.assertEqual(doc["status"], "proposta")
        self.assertFalse(doc["accepted_risk"])
        self.assertEqual(doc["expires_at"], iso(NOW + dt.timedelta(days=30)))

    def test_approve_requires_separation_and_role(self):
        doc = self._create()
        with self.assertRaises(MitigationError):
            self.service.approve(TENANT, doc["id"], "ops", role="approver", now=NOW)
        with self.assertRaises(AccessDenied):
            self.service.approve(TENANT, doc["id"], "apr", role="operator", now=NOW)

    def test_approve_marks_finding_mitigated_never_resolved(self):
        doc = self._create()
        approved = self.service.approve(TENANT, doc["id"], "apr", role="approver",
                                        accept_risk=True, now=NOW)
        self.assertEqual(approved["status"], "aprovada")
        self.assertEqual(approved["approved_by"], "apr")
        self.assertTrue(approved["accepted_risk"])
        self.assertEqual(approved["accepted_by"], "apr")
        statuses = [c[1] for c in self.calls]
        self.assertEqual(statuses, ["mitigado"])
        self.assertNotIn("resolvido", statuses)
        self.assertEqual(self.calls[0][2]["prazo"], approved["expires_at"])

    def test_reject_requires_reason(self):
        doc = self._create()
        with self.assertRaises(MitigationError):
            self.service.reject(TENANT, doc["id"], "apr", role="approver",
                                reason="curto", now=NOW)
        rejected = self.service.reject(
            TENANT, doc["id"], "apr", role="approver",
            reason="mitigacao insuficiente para o risco", now=NOW)
        self.assertEqual(rejected["status"], "rejeitada")

    def test_expire_scan_expires_and_reopens(self):
        doc = self._create(expires_days=1)
        self.service.approve(TENANT, doc["id"], "apr", role="approver", now=NOW)
        expired = self.service.expire_scan(TENANT, actor="apr", role="approver",
                                           now=NOW + dt.timedelta(days=2))
        self.assertEqual(len(expired), 1)
        self.assertEqual(expired[0]["id"], doc["id"])
        stored = self.service.get(TENANT, doc["id"])
        self.assertEqual(stored["status"], "expirada")
        last = self.calls[-1]
        self.assertEqual(last[1], "aberto")
        self.assertEqual(last[2]["motivo"], "mitigacao_expirada")

    def test_expiring_soon_window(self):
        doc = self._create(expires_days=3)
        self.service.approve(TENANT, doc["id"], "apr", role="approver", now=NOW)
        self.assertEqual(len(self.service.expiring_soon(TENANT, days=7, now=NOW)), 1)
        self.assertEqual(len(self.service.expiring_soon(TENANT, days=2, now=NOW)), 0)

    def test_renew_requires_new_justification_and_later_deadline(self):
        doc = self._create(expires_days=1)
        self.service.approve(TENANT, doc["id"], "apr", role="approver", now=NOW)
        with self.assertRaises(MitigationError):
            self.service.renew(TENANT, doc["id"], "ops", role="operator",
                               justification="curto", now=NOW)
        with self.assertRaises(MitigationError):
            self.service.renew(TENANT, doc["id"], "ops", role="operator",
                               justification="Prazo mantido para revisao em janeiro",
                               expires_days=1, now=NOW)
        renewed = self.service.renew(
            TENANT, doc["id"], "ops", role="operator",
            justification="Prazo estendido para a janela de manutencao de janeiro",
            expires_days=5, now=NOW + dt.timedelta(days=2))
        self.assertEqual(renewed["status"], "proposta")
        self.assertEqual(renewed["expires_at"],
                         iso(NOW + dt.timedelta(days=7)))
        self.assertTrue(renewed["history"])

    def test_mitigation_audited(self):
        doc = self._create()
        self.service.approve(TENANT, doc["id"], "apr", role="approver", now=NOW)
        actions = [r["action"] for r in self.store.audit_rows(tenant_id=TENANT)]
        self.assertIn("mitigacao.criada", actions)
        self.assertIn("mitigacao.aprovada", actions)
        self.assertTrue(self.store.audit_verify()[0])


class GovernanceTests(unittest.TestCase):
    def setUp(self):
        self.store = make_store(tempfile.mkdtemp())
        self.gov = GovernanceService(self.store, clock=lambda: NOW)

    def tearDown(self):
        self.store.close()

    def _plan(self, pid, status, tenant=TENANT, **extra):
        doc = {"id": pid, "tenant_id": tenant, "title": pid, "finding_ids": ["f1"],
               "steps": [], "status": status, "created_by": "ops",
               "created_at": iso(NOW), "window": None, "digest": "",
               "approvals": [], "risk": {}, "notes": ""}
        doc.update(extra)
        self.store.put(tenant, "plan", doc, pid)
        return doc

    def test_tenant_required(self):
        with self.assertRaises(GovernanceError):
            self.gov.dashboard("", actor="view", role="viewer")

    def test_dashboard_counts(self):
        self._plan("p1", "aguardando_aprovacao")
        self._plan("p2", "aprovado", approvals=[{
            "id": "apr_1", "decision": "aprovado", "plan_digest": "",
            "expires_at": iso(NOW - dt.timedelta(hours=1))}])
        self._plan("p3", "bloqueado", risk={"avisos": [{
            "tipo": "sem_correcao", "host": "10.0.0.9", "finding": "fnd_leg",
            "motivo": "sem_patch_publicado"}]})
        self.store.put(TENANT, "execution", {
            "id": "exe_1", "plan_id": "p2", "tenant_id": TENANT,
            "status": "falhou", "host_status": {"10.0.0.5": "falhou"},
            "aborted_reason": "falha no canario"}, "exe_1")
        self.store.put(TENANT, "mitigation", {
            "id": "mit_1", "tenant_id": TENANT, "host": "10.0.0.9",
            "status": "aprovada", "finding_ids": ["fnd_leg"],
            "expires_at": iso(NOW - dt.timedelta(days=1))}, "mit_1")
        self.store.put(TENANT, "mitigation", {
            "id": "mit_2", "tenant_id": TENANT, "host": "10.0.0.10",
            "status": "aprovada", "finding_ids": ["fnd_x"],
            "expires_at": iso(NOW + dt.timedelta(days=3))}, "mit_2")
        self.store.put(TENANT, "verification", {
            "id": "ver_1", "plan_id": "p2", "tenant_id": TENANT,
            "status": "confirmado"}, "ver_1")

        dash = self.gov.dashboard(TENANT, actor="view", role="viewer", now=NOW)
        self.assertEqual(dash["planos_total"], 3)
        self.assertEqual(dash["planos_por_status"].get("aguardando_aprovacao"), 1)
        self.assertEqual(len(dash["aprovacoes_pendentes"]), 1)
        self.assertEqual(len(dash["aprovacoes_expiradas"]), 1)
        self.assertEqual(len(dash["execucoes_com_falha"]), 1)
        self.assertEqual(dash["execucoes_com_falha"][0]["hosts_falhos"], ["10.0.0.5"])
        self.assertEqual(len(dash["achados_sem_correcao"]), 1)
        self.assertEqual(len(dash["mitigacoes_expiradas"]), 1)
        self.assertEqual(len(dash["mitigacoes_expirando"]), 1)
        self.assertEqual(dash["verificacoes"]["confirmado"], 1)

    def test_rbac_and_role_matrix(self):
        dash = self.gov.dashboard(TENANT, actor="view", role="viewer")
        self.assertEqual(dash["papel_consultado"], "viewer")
        with self.assertRaises(AccessDenied):
            self.gov.dashboard(TENANT, actor="x", role="inexistente")
        matrix = self.gov.role_matrix()
        self.assertIn("plano.aprovar", matrix["approver"])
        self.assertNotIn("plano.executar", matrix["viewer"])

    def test_tenant_isolation(self):
        self._plan("pA", "aguardando_aprovacao")
        self._plan("pB", "aguardando_aprovacao", tenant=TENANT_B)
        dash = self.gov.dashboard(TENANT, actor="view", role="viewer")
        self.assertEqual(dash["planos_total"], 1)
        self.assertIsNone(self.store.get(TENANT, "plan", "pB"))

    def test_sla_summary_by_severity(self):
        findings = [
            {"id": "f1", "severity": "critical", "status": "aberto",
             "first_seen": iso(NOW - dt.timedelta(days=10))},
            {"id": "f2", "severity": "high", "status": "aberto",
             "sla_due": iso(NOW + dt.timedelta(days=2))},
            {"id": "f3", "severity": "low", "status": "resolvido",
             "first_seen": iso(NOW - dt.timedelta(days=400))},
        ]
        sla = self.gov.sla_summary(findings, now=NOW)
        self.assertTrue(sla["disponivel"])
        self.assertEqual(sla["por_severidade"]["critical"]["vencidos"], 1)
        self.assertEqual(sla["por_severidade"]["high"]["proximos"], 1)
        self.assertEqual(sla["por_severidade"]["low"]["abertos"], 0)
        self.assertIn("f1", sla["vencidos"])
        self.assertIn("f2", sla["proximos"])


if __name__ == "__main__":
    unittest.main()