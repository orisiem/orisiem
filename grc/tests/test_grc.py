"""Suíte unittest do módulo GRC do ORI SIEM."""
import datetime
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from grc import (audit, audit_trail, controls, db, findings, frameworks, mapping, policies,
                 reports, risks, siem_bridge)  # noqa: E402
from grc.errors import PermissionDenied, SegregationError, ValidationError  # noqa: E402

TODAY = datetime.date.today()
ADM, AUD, AUDT, LEI = "admin", "auditor", "auditado", "leitor"
R_ADM, R_AUD, R_AUDT, R_LEI = "admin_grc", "auditor", "auditado", "leitor"


class BaseGrc(unittest.TestCase):
    def setUp(self):
        self.conn = db.connect(":memory:")
        db.init_db(self.conn)
        frameworks.register_catalogs(self.conn)
        db.create_tenant(self.conn, "t1", "Tenant Um")
        db.create_tenant(self.conn, "t2", "Tenant Dois")

    def tearDown(self):
        self.conn.close()

    def _controle(self, tenant="t1", code="CI-01", status="implementado", **kw):
        cid = controls.create_control(self.conn, tenant, ADM, R_ADM, code, "Controle " + code,
                                      kw.get("owner", "Riscos"), "mensal", "preventivo",
                                      "automatizado")
        controls.set_control_status(self.conn, tenant, ADM, R_ADM, cid, status, "situação")
        return cid


class TestCatalogoFrameworks(BaseGrc):
    def test_catalogo_completo_e_contagens(self):
        esperado = {"iso_27001": 93, "nist_csf": 22, "pci_dss": 12, "soc2": 13,
                    "cobit_2019": 40, "hipaa": 23, "cis_v8": 72, "lgpd": 39, "gdpr": 23}
        resumo = {r["code"]: r["controles"] for r in frameworks.catalog_summary(self.conn)}
        for code, minimo in esperado.items():
            self.assertIn(code, resumo, "catálogo ausente: " + code)
            self.assertGreaterEqual(resumo[code], minimo if code != "cis_v8" else 18,
                                    "contagem insuficiente em " + code)
        self.assertEqual(resumo["iso_27001"], 93)
        self.assertEqual(resumo["cis_v8"], 72)  # 18 controles + 54 salvaguardas

    def test_iso_27002_espelha_27001_com_diretrizes(self):
        cob = frameworks.catalog_controls(self.conn, "fw_iso_27002")
        self.assertEqual(len(cob), 93)
        self.assertTrue(all(c["objective"] for c in cob))
        self.assertTrue(any("Segmentar o controle de acesso" in c["objective"] for c in cob))

    def test_framework_personalizado_do_cliente(self):
        fid = frameworks.create_custom_framework(
            self.conn, "t1", ADM, R_ADM, "cli_01", "Framework Próprio",
            "Estrutura definida pelo cliente",
            [{"code": "C1", "title": "Controle do cliente", "objective": "Objeto do controle."}])
        codigos = [c["code"] for c in frameworks.catalog_controls(self.conn, fid)]
        self.assertEqual(codigos, ["C1"])
        self.assertNotIn(fid, [f["id"] for f in frameworks.list_frameworks(self.conn, "t2")])


class TestMapeamentoCruzado(BaseGrc):
    def test_um_controle_atende_varios_frameworks(self):
        cid = self._controle()
        res = mapping.apply_crosswalk(self.conn, "t1", ADM, R_ADM, cid, "controle_de_acesso")
        self.assertGreaterEqual(res["total"], 6)
        visao = mapping.mappings_of_control(self.conn, "t1", cid)
        self.assertEqual(visao["total"], res["total"])
        self.assertTrue({"iso_27001", "nist_csf", "cis_v8", "pci_dss", "soc2", "cobit_2019"}
                        .issubset(set(visao["frameworks"])))

    def test_mapeamento_duplicado_eh_ignorado(self):
        cid = self._controle()
        primeiro = mapping.map_control(self.conn, "t1", ADM, R_ADM, cid, "fw_iso_27001", "A.5.15")
        segundo = mapping.map_control(self.conn, "t1", ADM, R_ADM, cid, "fw_iso_27001", "A.5.15")
        self.assertIsNotNone(primeiro)
        self.assertIsNone(segundo)

    def test_cobertura_percentual_e_lacunas(self):
        cid = self._controle(status="implementado")
        mapping.map_control(self.conn, "t1", ADM, R_ADM, cid, "fw_pci_dss", "7")
        cov = mapping.coverage(self.conn, "t1", "fw_pci_dss")
        self.assertEqual(cov["total"], 12)
        self.assertEqual(cov["counts"]["implementado"], 1)
        self.assertEqual(cov["counts"]["nao_implementado"], 11)
        self.assertEqual(cov["coverage_pct"], round(100.0 * 1 / 12, 1))
        self.assertEqual(len(cov["gaps"]), 11)
        codigo_gap = [g for g in cov["gaps"] if g["code"] == "7"]
        self.assertEqual(codigo_gap, [])

    def test_controle_parcial_conta_meio(self):
        cid = self._controle(status="parcial")
        mapping.map_control(self.conn, "t1", ADM, R_ADM, cid, "fw_iso_31000", "R1")
        cov = mapping.coverage(self.conn, "t1", "fw_iso_31000")
        self.assertEqual(cov["counts"]["parcial"], 1)
        self.assertEqual(cov["coverage_pct"], round(100.0 * 0.5 / cov["total"], 1))

    def test_nao_aplicavel_sai_do_denominador(self):
        cid = self._controle(status="implementado")
        cid2 = self._controle(code="CI-02", status="nao_aplicavel")
        mapping.map_control(self.conn, "t1", ADM, R_ADM, cid, "fw_soc2", "CC6")
        mapping.map_control(self.conn, "t1", ADM, R_ADM, cid2, "fw_soc2", "CC7")
        cov = mapping.coverage(self.conn, "t1", "fw_soc2")
        self.assertEqual(cov["counts"]["nao_aplicavel"], 1)
        self.assertEqual(cov["applicable"], cov["total"] - 1)

    def test_controle_inexistente_no_catalogo(self):
        cid = self._controle()
        with self.assertRaises(ValidationError):
            mapping.map_control(self.conn, "t1", ADM, R_ADM, cid, "fw_iso_27001", "Z.9.9")


class TestEvidenciasEControles(BaseGrc):
    def test_evidencia_com_hash_sha256_e_verificacao(self):
        cid = self._controle()
        ev = controls.add_evidence(self.conn, "t1", AUDT, R_AUDT, cid, "Relatório",
                                   "EVD-01", content="conteudo-sintetico",
                                   valid_until=(TODAY + datetime.timedelta(days=90)).isoformat())
        self.assertEqual(len(ev["sha256"]), 64)
        ok = controls.verify_evidence(self.conn, "t1", ev["id"], content="conteudo-sintetico")
        self.assertTrue(ok["ok"])
        ruim = controls.verify_evidence(self.conn, "t1", ev["id"], content="outro-conteudo")
        self.assertFalse(ruim["ok"])

    def test_lembrete_de_renovacao_de_evidencia(self):
        cid = self._controle()
        controls.add_evidence(self.conn, "t1", AUDT, R_AUDT, cid, "Vencida", "EVD-02",
                              content="a", valid_until=(TODAY - datetime.timedelta(days=5)).isoformat())
        controls.add_evidence(self.conn, "t1", AUDT, R_AUDT, cid, "A vencer", "EVD-03",
                              content="b", valid_until=(TODAY + datetime.timedelta(days=10)).isoformat())
        controls.add_evidence(self.conn, "t1", AUDT, R_AUDT, cid, "Vigente", "EVD-04",
                              content="c", valid_until=(TODAY + datetime.timedelta(days=300)).isoformat())
        lista = controls.evidence_expiring(self.conn, "t1", days=30)
        titulos = [e["title"] for e in lista]
        self.assertIn("Vencida", titulos)
        self.assertIn("A vencer", titulos)
        self.assertNotIn("Vigente", titulos)
        self.assertTrue([e for e in lista if e["title"] == "Vencida"][0]["vencida"])

    def test_status_nao_aplicavel_exige_justificativa(self):
        with self.assertRaises(ValidationError):
            controls.create_control(self.conn, "t1", ADM, R_ADM, "CI-X", "Controle X", "Riscos",
                                    "anual", "preventivo", "manual", status="nao_aplicavel")

    def test_teste_de_controle_com_amostra(self):
        cid = self._controle()
        tid = controls.record_test(self.conn, "t1", AUD, R_AUD, cid, "eficacia_operacional",
                                   20, 20, 2, "parcial", "2 desvios em 20 amostras")
        self.assertTrue(tid.startswith("tst_"))
        with self.assertRaises(ValidationError):
            controls.record_test(self.conn, "t1", AUD, R_AUD, cid, "desenho", 10, 11, 0, "aprovado")


class TestFluxoCompletoAuditoria(BaseGrc):
    def _programa(self):
        pid = audit.create_program(self.conn, "t1", AUD, R_AUD, "Auditoria 2026", "Escopo sintético",
                                   ["fw_pci_dss"], "2026-01-01", "2026-03-31", lead="Auditor Líder",
                                   team=["Auditor Líder", "Auditor Externo"], criteria="PCI DSS 4.0")
        audit.generate_checklist(self.conn, "t1", AUD, R_AUD, pid)
        pbc = audit.create_pbc(self.conn, "t1", AUD, R_AUD, pid, "PBC-01", "Evidência solicitada",
                               (TODAY + datetime.timedelta(days=5)).isoformat(), "Gestor Auditado")
        audit.submit_pbc(self.conn, "t1", AUDT, R_AUDT, pbc, notes="atendida")
        audit.register_interview(self.conn, "t1", AUD, R_AUD, pid, "Gestor Auditado",
                                 TODAY.isoformat(), "Acessos", "Entrevista registrada.",
                                 "Gerente")
        return pid

    def test_fluxo_completo_ate_relatorio(self):
        pid = self._programa()
        itens = audit.checklist(self.conn, "t1", pid)
        self.assertEqual(len(itens), 12)
        falha = itens[0]
        audit.conclude_checklist_item(self.conn, "t1", AUD, R_AUD, falha["id"], "nao_conforme",
                                      notes="Sem evidência")
        for item in itens[1:]:
            audit.conclude_checklist_item(self.conn, "t1", AUD, R_AUD, item["id"], "conforme",
                                          evidence_ref="EVD-01")
        achado = findings.create_finding(
            self.conn, "t1", AUD, R_AUD, "Restrição de acesso insuficiente",
            "nao_conformidade_maior", "alta", "Acessos amplos encontrados na amostra.",
            criteria="PCI DSS 4.0 requisito 7", root_cause="Perfil genérico herdado.",
            recommendation="Reduzir perfis e revisar acessos.", program_id=pid,
            checklist_item_id=falha["id"])
        findings.approve_finding(self.conn, "t1", ADM, R_ADM, achado["id"])
        plano = findings.create_action_plan(self.conn, "t1", AUDT, R_AUDT, achado["id"],
                                            "Revisar perfis de acesso", "Gestor Auditado",
                                            (TODAY + datetime.timedelta(days=20)).isoformat())
        findings.update_action_plan(self.conn, "t1", AUDT, R_AUDT, plano["id"], "concluido", 100)
        findings.register_follow_up(self.conn, "t1", AUD, R_AUD, achado["id"], plano["id"],
                                    TODAY.isoformat(), "concluido", "eficaz", "Testado novamente")
        findings.close_finding(self.conn, "t1", ADM, R_ADM, achado["id"])
        fechamento = audit.close_program(self.conn, "t1", ADM, R_ADM, pid)
        self.assertEqual(fechamento["status"], "encerrado")
        self.assertEqual(len(fechamento["report_hash"]), 64)

        rep_json = reports.audit_report(self.conn, "t1", pid)
        self.assertEqual(rep_json["checklist"]["por_conclusao"]["conforme"], 11)
        self.assertEqual(len(rep_json["achados"]), 1)
        self.assertEqual(rep_json["achados"][0]["action_plans"][0]["follow_ups"][0]["status"],
                         "concluido")
        html = reports.audit_report_html(self.conn, "t1", pid)
        self.assertIn("Relatório de Auditoria", html)
        self.assertIn("Restrição de acesso insuficiente", html)
        self.assertIn("<style>", html)

    def test_encerramento_exige_checklist_concluido(self):
        pid = self._programa()
        with self.assertRaises(ValidationError):
            audit.close_program(self.conn, "t1", ADM, R_ADM, pid)

    def test_pbc_pendente_bloqueia_encerramento(self):
        pid = audit.create_program(self.conn, "t1", AUD, R_AUD, "Auditoria 2", "Escopo",
                                   ["fw_soc2"], "2026-01-01", "2026-02-01", lead="Auditor Líder")
        audit.generate_checklist(self.conn, "t1", AUD, R_AUD, pid)
        for item in audit.checklist(self.conn, "t1", pid):
            audit.conclude_checklist_item(self.conn, "t1", AUD, R_AUD, item["id"], "conforme")
        audit.create_pbc(self.conn, "t1", AUD, R_AUD, pid, "PBC-09", "Pendente",
                         (TODAY + datetime.timedelta(days=3)).isoformat(), "Gestor Auditado")
        with self.assertRaises(ValidationError):
            audit.close_program(self.conn, "t1", ADM, R_ADM, pid)


class TestSegregacaoDeFuncoes(BaseGrc):
    def test_auditor_nao_aprova_achado(self):
        achado = findings.create_finding(self.conn, "t1", AUD, R_AUD, "Achado", "observacao",
                                         "baixa", "Condição observada")
        with self.assertRaises(PermissionDenied):
            findings.approve_finding(self.conn, "t1", AUD, R_AUD, achado["id"])

    def test_quem_criou_nao_aprova(self):
        achado = findings.create_finding(self.conn, "t1", ADM, R_ADM, "Achado", "observacao",
                                         "baixa", "Condição observada")
        with self.assertRaises(SegregationError):
            findings.approve_finding(self.conn, "t1", ADM, R_ADM, achado["id"])

    def test_lider_nao_encerra_programa(self):
        pid = audit.create_program(self.conn, "t1", ADM, R_ADM, "Auditoria 3", "Escopo",
                                   ["fw_soc2"], "2026-01-01", "2026-02-01", lead=ADM)
        with self.assertRaises(SegregationError):
            audit.close_program(self.conn, "t1", ADM, R_ADM, pid)

    def test_responsavel_nao_verifica_follow_up(self):
        achado = findings.create_finding(self.conn, "t1", AUD, R_AUD, "Achado", "observacao",
                                         "baixa", "Condição")
        plano = findings.create_action_plan(self.conn, "t1", AUDT, R_AUDT, achado["id"],
                                            "Ação", "Gestor Auditado", TODAY.isoformat())
        with self.assertRaises(SegregationError):
            findings.register_follow_up(self.conn, "t1", "Gestor Auditado", R_AUD,
                                        achado["id"], plano["id"], TODAY.isoformat(), "concluido")

    def test_excecao_exige_aprovador_distinto(self):
        with self.assertRaises(ValidationError):
            policies.create_exception(self.conn, "t1", AUDT, R_AUDT, "Justificativa", AUDT,
                                      (TODAY + datetime.timedelta(days=30)).isoformat())


class TestExcecaoVencida(BaseGrc):
    def test_excecao_vencida_vira_achado(self):
        cid = self._controle()
        exc = policies.create_exception(self.conn, "t1", AUDT, R_AUDT,
                                        "Controle legado em desativação", ADM,
                                        (TODAY + datetime.timedelta(days=5)).isoformat(),
                                        internal_control_id=cid)
        futuro = (TODAY + datetime.timedelta(days=10)).isoformat()
        res = policies.sweep_expired_exceptions(self.conn, "t1", ADM, R_ADM, today=futuro)
        self.assertEqual(res["expired"], 1)
        self.assertEqual(len(res["findings"]), 1)
        achados = findings.list_findings(self.conn, "t1")
        self.assertEqual(len(achados), 1)
        self.assertEqual(achados[0]["source"], "excecao_vencida")
        self.assertEqual(achados[0]["category"], "nao_conformidade_menor")
        self.assertEqual(achados[0]["severity"], "alta")
        excs = policies.list_exceptions(self.conn, "t1")
        self.assertEqual(excs[0]["status"], "vencida")
        self.assertEqual(excs[0]["finding_id"], achados[0]["id"])
        # idempotência: segunda varredura não gera novo achado
        res2 = policies.sweep_expired_exceptions(self.conn, "t1", ADM, R_ADM, today=futuro)
        self.assertEqual(res2["expired"], 0)


class TestGestaoDeRiscos(BaseGrc):
    def test_risco_inerente_residual_e_apetite(self):
        risks.configure_appetite(self.conn, "t1", ADM, R_ADM, 4, 9, 15, "medio")
        r = risks.create_risk(self.conn, "t1", ADM, R_ADM, "Vazamento", "Exfiltração",
                              "Acesso amplo", 4, 5, "Segurança", "mitigar")
        self.assertEqual(r["inherent_score"], 20)
        self.assertEqual(r["inherent_band"], "critico")
        res = risks.set_residual(self.conn, "t1", ADM, R_ADM, r["id"], 2, 4)
        self.assertEqual(res["residual_score"], 8)
        self.assertEqual(res["residual_band"], "moderado")
        self.assertEqual(risks.appetite_breaches(self.conn, "t1"), [])
        with self.assertRaises(ValidationError):
            risks.set_residual(self.conn, "t1", ADM, R_ADM, r["id"], 5, 5)

    def test_aceitacao_exige_justificativa_e_prazo(self):
        with self.assertRaises(ValidationError):
            risks.create_risk(self.conn, "t1", ADM, R_ADM, "Risco", "Ameaça", "Vulnerabilidade",
                              2, 2, "Dono", treatment="aceitar")

    def test_matriz_de_calor_5x5(self):
        risks.create_risk(self.conn, "t1", ADM, R_ADM, "R1", "T1", "V1", 5, 5, "Dono")
        risks.create_risk(self.conn, "t1", ADM, R_ADM, "R2", "T2", "V2", 1, 1, "Dono")
        m = risks.matrix(self.conn, "t1")
        self.assertEqual(len(m["grid"]), 5)
        self.assertTrue(all(len(linha["cells"]) == 5 for linha in m["grid"]))
        self.assertEqual(m["grid"][0]["impact"], 5)
        celula = m["grid"][0]["cells"][4]
        self.assertEqual(celula["likelihood"], 5)
        self.assertEqual(celula["score"], 25)
        self.assertEqual(celula["count"], 1)
        self.assertEqual(celula["band"], "critico")
        self.assertEqual(m["total"], 2)

    def test_vinculos_risco_controle_achado_ativo(self):
        cid = self._controle()
        ativo = risks.create_asset(self.conn, "t1", ADM, R_ADM, "Servidor de aplicação",
                                   "servidor", "alta")
        r = risks.create_risk(self.conn, "t1", ADM, R_ADM, "Risco vinculado", "T", "V", 3, 3, "Dono")
        achado = findings.create_finding(self.conn, "t1", AUD, R_AUD, "Achado vinculado",
                                         "observacao", "baixa", "Condição")
        risks.link_control(self.conn, "t1", ADM, R_ADM, r["id"], cid)
        risks.link_finding(self.conn, "t1", ADM, R_ADM, r["id"], achado["id"])
        risks.link_asset(self.conn, "t1", ADM, R_ADM, r["id"], ativo)
        links = risks.risk_links(self.conn, "t1", r["id"])
        self.assertEqual(len(links["controls"]), 1)
        self.assertEqual(len(links["findings"]), 1)
        self.assertEqual(len(links["assets"]), 1)


class TestIntegracaoSiemEPaineis(BaseGrc):
    def test_evento_siem_gera_achado_e_deduplica(self):
        ev = siem_bridge.ingest_event(self.conn, "t1", ADM, R_ADM, "vuln_scanner", "VULN-01",
                                      "Vulnerabilidade crítica", "critica")
        self.assertEqual(ev["duplicate"], False)
        achados = findings.list_findings(self.conn, "t1")
        self.assertEqual(len(achados), 1)
        self.assertEqual(achados[0]["source"], "vuln_scanner")
        self.assertEqual(achados[0]["category"], "nao_conformidade_maior")
        dup = siem_bridge.ingest_event(self.conn, "t1", ADM, R_ADM, "vuln_scanner", "VULN-01",
                                       "Vulnerabilidade crítica", "critica")
        self.assertEqual(dup["duplicate"], True)
        self.assertEqual(len(findings.list_findings(self.conn, "t1")), 1)

    def test_painel_de_conformidade_e_relatorio_executivo(self):
        cid = self._controle()
        mapping.apply_crosswalk(self.conn, "t1", ADM, R_ADM, cid, "controle_de_acesso")
        d = policies.compliance_dashboard(self.conn, "t1")
        self.assertIn("conformidade_por_framework", d)
        self.assertIn("resumo", d)
        self.assertGreater(len(d["conformidade_por_framework"]), 10)
        snap = policies.save_snapshot(self.conn, "t1", ADM, R_ADM, period="2026-03")
        self.assertEqual(len(snap["hash"]), 64)
        html = reports.executive_report_html(self.conn, "t1", period="2026-03")
        self.assertIn("Relatório Executivo de Conformidade", html)

    def test_aceite_de_politica_e_revisao_pendente(self):
        pol = policies.create_policy(self.conn, "t1", ADM, R_ADM, "POL-01", "Política",
                                     "Segurança", "conteúdo", 12,
                                     last_review=(TODAY - datetime.timedelta(days=400)).isoformat())
        policies.record_acceptance(self.conn, "t1", "colab", R_AUDT, pol["id"], "Colaborador A")
        stats = policies.acceptance_stats(self.conn, "t1")
        self.assertEqual(stats[0]["aceites"], 1)
        pendentes = policies.policies_due_review(self.conn, "t1")
        self.assertEqual(len(pendentes), 1)

    def test_kri_maior_melhor_e_menor_melhor(self):
        k1 = policies.create_kri(self.conn, "t1", ADM, R_ADM, "KRI-01", "Cobertura", "cob",
                                 80.0, 60.0, 40.0, "maior_melhor")
        self.assertEqual(policies.update_kri(self.conn, "t1", ADM, R_ADM, k1, 85.0), "ok")
        self.assertEqual(policies.update_kri(self.conn, "t1", ADM, R_ADM, k1, 55.0), "atencao")
        self.assertEqual(policies.update_kri(self.conn, "t1", ADM, R_ADM, k1, 10.0), "critico")
        k2 = policies.create_kri(self.conn, "t1", ADM, R_ADM, "KRI-02", "Planos vencidos", "pv",
                                 0.0, 2.0, 5.0, "menor_melhor")
        self.assertEqual(policies.update_kri(self.conn, "t1", ADM, R_ADM, k2, 0.0), "ok")
        self.assertEqual(policies.update_kri(self.conn, "t1", ADM, R_ADM, k2, 4.0), "atencao")


class TestIsolamentoETrilha(BaseGrc):
    def test_isolamento_por_tenant(self):
        c1 = self._controle(tenant="t1", code="CI-01")
        c2 = self._controle(tenant="t2", code="CI-01")
        mapping.map_control(self.conn, "t1", ADM, R_ADM, c1, "fw_iso_27001", "A.5.15")
        self.assertEqual(mapping.mappings_of_control(self.conn, "t2", c2)["total"], 0)
        self.assertEqual(mapping.coverage(self.conn, "t2", "fw_iso_27001")["coverage_pct"], 0.0)
        self.assertEqual(len(controls.list_controls(self.conn, "t1")), 1)
        self.assertEqual(len(controls.list_controls(self.conn, "t2")), 1)
        achado = findings.create_finding(self.conn, "t1", AUD, R_AUD, "Achado T1", "observacao",
                                         "baixa", "Condição")
        self.assertEqual(len(findings.list_findings(self.conn, "t2")), 0)
        with self.assertRaises(Exception):
            mapping.map_control(self.conn, "t2", ADM, R_ADM, c1, "fw_iso_27001", "A.5.16")
        with self.assertRaises(Exception):
            findings.approve_finding(self.conn, "t2", ADM, R_ADM, achado["id"])

    def test_rbac_nega_por_papel(self):
        with self.assertRaises(PermissionDenied):
            controls.create_control(self.conn, "t1", LEI, R_LEI, "CI-01", "Controle", "Dono",
                                    "mensal", "preventivo", "manual")
        with self.assertRaises(PermissionDenied):
            risks.create_risk(self.conn, "t1", AUD, R_AUD, "R", "T", "V", 2, 2, "Dono")
        with self.assertRaises(PermissionDenied):
            audit.create_program(self.conn, "t1", AUDT, R_AUDT, "P", "Escopo", ["fw_soc2"],
                                 "2026-01-01", "2026-02-01", lead="X")

    def test_cadeia_de_hash_integra_e_detecta_adulteracao(self):
        cid = self._controle()
        mapping.map_control(self.conn, "t1", ADM, R_ADM, cid, "fw_iso_27001", "A.5.15")
        controls.add_evidence(self.conn, "t1", AUDT, R_AUDT, cid, "Evidência", "E1",
                              content="dado", valid_until=(TODAY + datetime.timedelta(days=30)).isoformat())
        res = audit_trail.verify_chain(self.conn, "t1")
        self.assertTrue(res["ok"])
        self.assertGreaterEqual(res["entries"], 4)
        self.assertTrue(audit_trail.verify_chain(self.conn, "t2")["ok"])
        self.conn.execute("UPDATE audit_log SET actor='adulterado' WHERE seq=2")
        quebra = audit_trail.verify_chain(self.conn, "t1")
        self.assertFalse(quebra["ok"])
        self.assertEqual(quebra["broken_seq"], 2)


if __name__ == "__main__":
    unittest.main(verbosity=2)