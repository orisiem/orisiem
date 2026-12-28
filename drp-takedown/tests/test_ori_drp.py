# tests/test_ori_drp.py
"""Testes automatizados do ORI DRP & TAKEDOWN (unittest, stdlib)."""
from __future__ import annotations

import os
import tempfile
import unittest
from datetime import datetime, timedelta, timezone

from ori_drp import (
    AssetType,
    CaseStatus,
    Confidence,
    Criticality,
    FindingType,
    OriDrp,
    Severity,
)
from ori_drp.errors import (
    DuplicateError,
    GovernanceError,
    WorkflowError,
)
from ori_drp.takedown import TRANSITIONS


class DrpTestCase(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.mkdtemp(prefix="ori_drp_test_")
        self.app = OriDrp(os.path.join(self.tmp, "test.db"))
        self.app.bootstrap()
        self.tenant = self.app.assets.create_tenant("Cliente Teste", tenant_id="ten1")
        self.tenant_id = self.tenant["id"]
        self.asset = self.app.assets.register_asset(
            self.tenant_id, AssetType.OFFICIAL_DOMAIN, "marca.com.br",
            label="Portal oficial", criticality=Criticality.HIGH, actor="analista"
        )
        self.channels = {c["platform_type"]: c for c in self.app.channels.list()}

    def tearDown(self) -> None:
        self.app.close()

    # utilidades ---------------------------------------------------------------
    def _finding(self, ftype=FindingType.PHISHING_SITE, **kw):
        return self.app.findings.record_finding(
            self.tenant_id, ftype, "Achado sintético",
            source="coleta_sintetica", source_url="hxxps://marca-falsa[.]com/login",
            asset_id=self.asset["id"], severity=Severity.HIGH,
            confidence=Confidence.HIGH, actor="analista", **kw
        )

    def _evidence(self, finding_id):
        self.app.evidence.add_evidence(finding_id, "url",
                                       value="hxxps://marca-falsa[.]com/login",
                                       source_url="hxxps://marca-falsa[.]com/login",
                                       actor="analista")
        self.app.evidence.add_evidence(finding_id, "screenshot_ref",
                                       value="capturas/marca-falsa.png",
                                       actor="analista")
        self.app.evidence.add_evidence(finding_id, "rdap",
                                       value="registrador: exemplo; criado: 2026-12-20",
                                       actor="analista")

    def _approved_case(self):
        f = self._finding()
        self._evidence(f["id"])
        case = self.app.takedown.open_case(
            self.tenant_id, f["id"], "analista",
            channel_id=self.channels["hospedagem"]["id"]
        )
        self.app.takedown.triage(case["id"], "analista")
        self.app.takedown.approve(case["id"], "coordenador", "coordenador",
                                  "Evidência suficiente; phishing ativo.")
        return case["id"]

    # testes -------------------------------------------------------------------
    def test_catalogo_canais_semeado(self):
        self.assertEqual(len(self.app.channels.list()), 11)
        self.assertTrue(all(c["official"] == 1 for c in self.app.channels.list()))
        self.assertTrue(all(c["official"] for c in self.app.channels.list()))

    def test_ativo_duplicado_rejeitado(self):
        with self.assertRaises(DuplicateError):
            self.app.assets.register_asset(
                self.tenant_id, AssetType.OFFICIAL_DOMAIN, "marca.com.br"
            )

    def test_escore_calculado(self):
        f = self._finding()
        # 75 (alta) × 1.0 (alta confiança) × 1.0 (criticidade alta) = 75.0
        self.assertEqual(f["score"], 75.0)

    def test_transicoes_validas_e_invalidas(self):
        case_id = self._approved_case()
        # de aprovado só pode ir para pacote_gerado ou encerrado
        with self.assertRaises(WorkflowError):
            self.app.takedown.submit(case_id, "analista")
        # estado terminal
        self.assertTrue(TRANSITIONS[CaseStatus.DISMISSED] == ())

    def test_sem_aprovacao_nao_envia(self):
        f = self._finding()
        self._evidence(f["id"])
        case = self.app.takedown.open_case(
            self.tenant_id, f["id"], "analista",
            channel_id=self.channels["hospedagem"]["id"]
        )
        with self.assertRaises(GovernanceError):
            self.app.takedown.submit(case["id"], "analista")

    def test_segregacao_de_funcao(self):
        f = self._finding()
        self._evidence(f["id"])
        case = self.app.takedown.open_case(
            self.tenant_id, f["id"], "analista",
            channel_id=self.channels["hospedagem"]["id"]
        )
        self.app.takedown.triage(case["id"], "analista")
        with self.assertRaises(GovernanceError):
            self.app.takedown.approve(case["id"], "analista", "coordenador", "autoaprovação")

    def test_papel_nao_autorizado_nao_aprova(self):
        f = self._finding()
        self._evidence(f["id"])
        case = self.app.takedown.open_case(
            self.tenant_id, f["id"], "analista",
            channel_id=self.channels["hospedagem"]["id"]
        )
        self.app.takedown.triage(case["id"], "analista")
        with self.assertRaises(GovernanceError):
            self.app.takedown.approve(case["id"], "estagiario", "estagiario", "sem papel")

    def test_fluxo_completo_ate_remocao_e_reincidencia(self):
        case_id = self._approved_case()
        pkg = self.app.takedown.build_package(case_id, "analista", out_dir=self.tmp)
        self.assertTrue(os.path.exists(pkg["arquivo_json"]))
        self.assertTrue(os.path.exists(pkg["arquivo_md"]))
        self.assertEqual(pkg["evidencia_faltante"], [])
        case = self.app.takedown.submit(case_id, "analista")
        self.assertEqual(case["status"], CaseStatus.SUBMITTED.value)
        self.assertIsNotNone(case["first_response_due"])
        case = self.app.takedown.mark_in_review(case_id, "coordenador")
        self.assertEqual(case["status"], CaseStatus.IN_REVIEW.value)
        case = self.app.takedown.mark_removed(case_id, "coordenador")
        self.assertEqual(case["status"], CaseStatus.REMOVED.value)
        case = self.app.takedown.mark_recurrence(case_id, "coordenador")
        self.assertEqual(case["status"], CaseStatus.RECURRING.value)
        eventos = self.app.takedown.timeline(case_id)
        self.assertEqual(len(eventos), 7)
        self.assertEqual(eventos[-1]["to_status"], "reincidente")

    def test_refused_permite_nova_aprovacao(self):
        case_id = self._approved_case()
        self.app.takedown.build_package(case_id, "analista", out_dir=self.tmp)
        self.app.takedown.submit(case_id, "analista")
        self.app.takedown.mark_refused(case_id, "coordenador", reason="Registrador pediu mais dados")
        case = self.app.takedown.retry_after_refusal(
            case_id, "analista", channel_id=self.channels["registrador"]["id"]
        )
        self.assertEqual(case["status"], CaseStatus.AWAITING_APPROVAL.value)
        self.assertEqual(case["channel_id"], self.channels["registrador"]["id"])

    def test_sla_vencido_gera_alerta(self):
        case_id = self._approved_case()
        self.app.takedown.build_package(case_id, "analista", out_dir=self.tmp)
        self.app.takedown.submit(case_id, "analista")
        futuro = datetime.now(timezone.utc) + timedelta(hours=200)
        alerts = self.app.takedown.sla_alerts(self.tenant_id, now=futuro)
        self.assertGreaterEqual(len(alerts), 1)
        self.assertTrue(any(a["estado"] == "vencido" for a in alerts))

    def test_sla_proximo_vencimento(self):
        case_id = self._approved_case()
        self.app.takedown.build_package(case_id, "analista", out_dir=self.tmp)
        case = self.app.takedown.submit(case_id, "analista")
        # 12 horas antes do primeiro prazo
        from ori_drp.models import parse_ts
        due = parse_ts(case["first_response_due"])
        alerts = self.app.takedown.sla_alerts(self.tenant_id, now=due - timedelta(hours=12))
        self.assertTrue(any(a["estado"] == "proximo_vencimento" for a in alerts))

    def test_hunting_vira_caso_drp_com_referencia(self):
        f = self.app.hunting.finding_from_hunting(
            self.tenant_id, FindingType.SIMILAR_DOMAIN, "Domínio parecido detectado no hunting",
            hunting_finding_id="HUNT-2026-0001", hunting_url="ori://hunting/HUNT-2026-0001",
            actor="hunter", asset_id=self.asset["id"]
        )
        self.assertEqual(f["origin"], "hunting")
        self.assertEqual(f["hunting_ref"]["achado_hunting_id"], "HUNT-2026-0001")
        case = self.app.hunting.case_from_hunting(self.tenant_id, f["id"], "hunter")
        self.assertEqual(case["origin"], "hunting")
        self.assertEqual(case["hunting_ref"]["sistema"], "ORI SIEM / Threat Hunting")

    def test_lgpd_minimizacao_no_pacote(self):
        f = self._finding()
        self.app.evidence.add_evidence(
            f["id"], "url", value="hxxps://marca-falsa[.]com/login?u=joao@exemplo.com",
            contains_personal_data=True, actor="analista"
        )
        self.app.evidence.add_evidence(f["id"], "screenshot_ref",
                                       value="capturas/1.png", actor="analista")
        case = self.app.takedown.open_case(
            self.tenant_id, f["id"], "analista",
            channel_id=self.channels["hospedagem"]["id"]
        )
        self.app.takedown.triage(case["id"], "analista")
        self.app.takedown.approve(case["id"], "coordenador", "coordenador", "ok")
        pkg = self.app.takedown.build_package(case["id"], "analista", out_dir=self.tmp)
        with open(pkg["arquivo_json"], encoding="utf-8") as fh:
            content = fh.read()
        self.assertNotIn("joao@exemplo.com", content)
        self.assertIn("jo***@exemplo.com", content)

    def test_isolamento_entre_tenants(self):
        outro = self.app.assets.create_tenant("Outro Cliente")
        with self.assertRaises(Exception):
            self.app.takedown.open_case(
                outro["id"], self._finding()["id"], "analista"
            )

    def test_auditoria_encadeada_e_verificacao(self):
        self._approved_case()
        result = self.app.store.verify_audit()
        self.assertTrue(result["ok"])
        self.assertGreater(result["checked"], 0)
        # adulterar um registro deve quebrar a cadeia
        self.app.store.conn.execute(
            "UPDATE audit_log SET actor = 'intruso' WHERE seq = 2"
        )
        self.app.store.conn.commit()
        broken = self.app.store.verify_audit()
        self.assertFalse(broken["ok"])
        self.assertIn(2, broken["problems"])

    def test_pacote_nao_gera_sem_aprovacao(self):
        f = self._finding()
        self._evidence(f["id"])
        case = self.app.takedown.open_case(
            self.tenant_id, f["id"], "analista",
            channel_id=self.channels["hospedagem"]["id"]
        )
        with self.assertRaises(WorkflowError):
            self.app.takedown.build_package(case["id"], "analista", out_dir=self.tmp)


if __name__ == "__main__":
    unittest.main()