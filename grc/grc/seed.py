"""grc/seed.py — dados sintéticos de demonstração (nenhuma rede, nenhum dado real)."""
import datetime
import json

from . import (audit, audit_trail, controls, db, findings, frameworks, mapping, policies,
               reports, risks, siem_bridge)


def seed(conn, tenant_id="alfa", tenant_name="Organização Sintética Alfa"):
    if conn.execute("SELECT 1 FROM tenants WHERE id=?", (tenant_id,)).fetchone():
        return {"tenant": tenant_id, "skipped": True}
    db.create_tenant(conn, tenant_id, tenant_name)
    frameworks.register_catalogs(conn)
    today = datetime.date.today()
    out = {"tenant": tenant_id}

    adm, aud, audt, lei = "Admin GRC", "Auditor Externo", "Gestor Auditado", "Leitor"
    r_adm, r_aud, r_audt, r_lei = "admin_grc", "auditor", "auditado", "leitor"

    # --- controles internos e mapeamento cruzado -----------------------------
    ctrl_ids = []
    definicoes = [
        ("CI-01", "Gestão de acessos e revisão periódica", "acessos", "mensal", "preventivo", "automatizado", "controle_de_acesso"),
        ("CI-02", "Gestão contínua de vulnerabilidades", "seguranca", "semanal", "detectivo", "hibrido", "gestao_de_vulnerabilidades"),
        ("CI-03", "Centralização e revisão de trilhas de auditoria", "seguranca", "diario", "detectivo", "automatizado", "registro_de_eventos"),
        ("CI-04", "Resposta a incidentes de segurança", "seguranca", "continuo", "corretivo", "manual", "resposta_a_incidentes"),
        ("CI-05", "Privacidade e proteção de dados pessoais", "dpo", "trimestral", "preventivo", "manual", "protecao_de_dados_pessoais"),
        ("CI-06", "Continuidade de negócios e backups", "infraestrutura", "trimestral", "preventivo", "hibrido", "continuidade_de_negocios"),
    ]
    for code, title, owner, freq, ctype, auto, grupo in definicoes:
        cid = controls.create_control(conn, tenant_id, adm, r_adm, code, title, owner, freq,
                                     ctype, auto, "Controle sintético do tenant.")
        mapping.apply_crosswalk(conn, tenant_id, adm, r_adm, cid, grupo)
        ctrl_ids.append(cid)
    controls.set_control_status(conn, tenant_id, adm, r_adm, ctrl_ids[0], "implementado", "Testado no período.")
    controls.set_control_status(conn, tenant_id, adm, r_adm, ctrl_ids[1], "implementado", "Varredura semanal ativa.")
    controls.set_control_status(conn, tenant_id, adm, r_adm, ctrl_ids[2], "parcial", "Cobertura de 70% dos ativos.")
    controls.set_control_status(conn, tenant_id, adm, r_adm, ctrl_ids[3], "implementado", "Plano revisado.")
    controls.set_control_status(conn, tenant_id, adm, r_adm, ctrl_ids[4], "parcial", "RIPD em elaboração.")
    controls.set_control_status(conn, tenant_id, adm, r_adm, ctrl_ids[5], "implementado", "Teste de restauração executado.")

    # --- evidências com hash e vencimento ------------------------------------
    controls.add_evidence(conn, tenant_id, audt, r_audt, ctrl_ids[0], "Relatório de recertificação de acessos",
                          "EVD-2026-001", content="recertificacao-acessos-2026-03",
                          valid_until=(today + datetime.timedelta(days=200)).isoformat())
    controls.add_evidence(conn, tenant_id, audt, r_audt, ctrl_ids[1], "Relatório de varredura de vulnerabilidades",
                          "EVD-2026-002", content="varredura-2026-03",
                          valid_until=(today + datetime.timedelta(days=20)).isoformat())
    controls.add_evidence(conn, tenant_id, audt, r_audt, ctrl_ids[2], "Extrato de revisão das trilhas",
                          "EVD-2025-014", content="revisao-trilhas-2025",
                          valid_until=(today - datetime.timedelta(days=10)).isoformat())

    # --- testes de controle ---------------------------------------------------
    controls.record_test(conn, tenant_id, aud, r_aud, ctrl_ids[0], "desenho", 5, 5, 0, "aprovado",
                         "Desenho adequado ao risco.")
    controls.record_test(conn, tenant_id, aud, r_aud, ctrl_ids[2], "eficacia_operacional", 25, 25, 4,
                         "parcial", "Desvios em 4 de 25 amostras.")

    # --- programa de auditoria completo --------------------------------------
    pid = audit.create_program(
        conn, tenant_id, aud, r_aud, "Auditoria de conformidade 2026",
        "Perímetro corporativo, ambientes de produção e processos de privacidade.",
        ["fw_iso_27001", "fw_lgpd", "fw_nist_csf"], "2026-01-01", "2026-03-31",
        lead="Auditor Líder", team=["Auditor Externo", "Auditor Líder"],
        criteria="ISO/IEC 27001:2022, LGPD e NIST CSF 2.0.")
    audit.add_schedule_item(conn, tenant_id, aud, r_aud, pid, "Reunião de abertura", "Auditor Líder",
                            "2026-01-05", "2026-01-05")
    audit.add_schedule_item(conn, tenant_id, aud, r_aud, pid, "Execução de testes", "Auditor Externo",
                            "2026-01-06", "2026-02-20")
    audit.add_schedule_item(conn, tenant_id, aud, r_aud, pid, "Encerramento e relatório", "Auditor Líder",
                            "2026-02-21", "2026-03-31")
    audit.generate_checklist(conn, tenant_id, aud, r_aud, pid)
    items = audit.checklist(conn, tenant_id, pid, role="leitor")
    for i, item in enumerate(items):
        conclusao = "nao_conforme" if i == 7 else "conforme"
        audit.conclude_checklist_item(conn, tenant_id, aud, r_aud, item["id"], conclusao,
                                      evidence_ref="EVD-2026-001" if conclusao == "conforme" else None,
                                      notes="Avaliação sintética.")
    pbc1 = audit.create_pbc(conn, tenant_id, aud, r_aud, pid, "PBC-01",
                            "Enviar evidência de recertificação de acessos.",
                            (today + datetime.timedelta(days=5)).isoformat(), "Gestor Auditado",
                            control_ref="CI-01")
    audit.submit_pbc(conn, tenant_id, audt, r_audt, pbc1, notes="Evidência entregue.")
    pbc2 = audit.create_pbc(conn, tenant_id, aud, r_aud, pid, "PBC-02",
                            "Enviar relatório de teste de restauração.",
                            (today + datetime.timedelta(days=7)).isoformat(), "Gestor Auditado",
                            control_ref="CI-06")
    audit.submit_pbc(conn, tenant_id, audt, r_audt, pbc2, notes="Relatório anexado por referência.")
    audit.register_interview(conn, tenant_id, aud, r_aud, pid, "Gestor Auditado", "2026-01-12",
                             "Gestão de acessos", "Entrevista sintética sobre o processo de acessos.",
                             "Gerente de Operações")

    chk_falha = [i for i in items if i["conclusion"] == "nao_conforme"][0]
    f1 = findings.create_finding(
        conn, tenant_id, aud, r_aud,
        title="Revisão de trilhas de auditoria incompleta",
        category="nao_conformidade_menor", severity="media",
        condition="4 de 25 amostras não apresentaram evidência de revisão das trilhas.",
        criteria="ISO/IEC 27001 A.8.15 e política interna de registros.",
        root_cause="Ausência de rotina formal de revisão para ativos fora do escopo automatizado.",
        recommendation="Estender a rotina de revisão aos ativos restantes e registrar evidência.",
        program_id=pid, source="auditoria", source_ref=chk_falha["catalog_code"],
        internal_control_id=ctrl_ids[2], checklist_item_id=chk_falha["id"])
    findings.approve_finding(conn, tenant_id, adm, r_adm, f1["id"])
    plan = findings.create_action_plan(conn, tenant_id, audt, r_audt, f1["id"],
                                       "Incluir os ativos restantes na rotina de revisão automática.",
                                       "Gestor Auditado",
                                       (today + datetime.timedelta(days=30)).isoformat())
    findings.update_action_plan(conn, tenant_id, audt, r_audt, plan["id"], "concluido", 100)
    findings.register_follow_up(conn, tenant_id, aud, r_aud, f1["id"], plan["id"],
                                today.isoformat(), "concluido",
                                effectiveness="eficaz", notes="Verificação por amostragem.")
    findings.register_follow_up(conn, tenant_id, aud, r_aud, f1["id"], plan["id"],
                                today.isoformat(), "concluido",
                                effectiveness="eficaz", notes="Verificação registrada.")
    findings.close_finding(conn, tenant_id, adm, r_adm, f1["id"])

    # --- riscos ---------------------------------------------------------------
    risks.configure_appetite(conn, tenant_id, adm, r_adm, 4, 9, 15, "medio")
    asset_id = risks.create_asset(conn, tenant_id, adm, r_adm, "Base de dados de clientes",
                                  "banco_de_dados", "critica", "Infraestrutura")
    r1 = risks.create_risk(conn, tenant_id, adm, r_adm, "Vazamento de dados de clientes",
                           "Exfiltração por credencial comprometida",
                           "Revisão de acessos sem recertificação",
                           4, 5, "Segurança", "mitigar", asset="Base de dados de clientes",
                           process="Atendimento")
    risks.set_residual(conn, tenant_id, adm, r_adm, r1["id"], 2, 4)
    risks.link_control(conn, tenant_id, adm, r_adm, r1["id"], ctrl_ids[0])
    risks.link_finding(conn, tenant_id, adm, r_adm, r1["id"], f1["id"])
    risks.link_asset(conn, tenant_id, adm, r_adm, r1["id"], asset_id)
    r2 = risks.create_risk(conn, tenant_id, adm, r_adm, "Indisponibilidade do serviço de atendimento",
                           "Ataque de negação de serviço", "Ausência de teste de capacidade",
                           3, 4, "Infraestrutura", "transferir", asset="Portal de atendimento")
    risks.set_residual(conn, tenant_id, adm, r_adm, r2["id"], 1, 4)
    r3 = risks.create_risk(conn, tenant_id, adm, r_adm, "Uso indevido de dados em ambiente de teste",
                           "Cópia de dados de produção em testes", "Mascaramento incompleto",
                           2, 4, "Segurança", "aceitar", asset="Ambiente de testes",
                           treatment_justification="Risco aceito até a conclusão do projeto de mascaramento.",
                           accepted_until=(today + datetime.timedelta(days=180)).isoformat())
    risks.set_residual(conn, tenant_id, adm, r_adm, r3["id"], 2, 3)

    # --- políticas, aceites, exceções, KRIs ----------------------------------
    pol1 = policies.create_policy(conn, tenant_id, adm, r_adm, "POL-01",
                                  "Política de Segurança da Informação", "Segurança",
                                  "Conteúdo sintético da política de segurança da informação.",
                                  12, last_review=(today - datetime.timedelta(days=30)).isoformat())
    policies.create_policy(conn, tenant_id, adm, r_adm, "POL-02",
                           "Política de Privacidade e Proteção de Dados", "DPO",
                           "Conteúdo sintético da política de privacidade.", 12,
                           last_review=(today - datetime.timedelta(days=400)).isoformat())
    for emp in ("Colaborador A", "Colaborador B", "Colaborador C"):
        policies.record_acceptance(conn, tenant_id, emp.lower(), r_audt, pol1["id"], emp)
    exc = policies.create_exception(
        conn, tenant_id, audt, r_audt,
        "Controle de revisão trimestral de acessos não aplicável ao legado em desativação.",
        "Admin GRC", (today - datetime.timedelta(days=3)).isoformat(),
        internal_control_id=ctrl_ids[0], framework_id="fw_iso_27001", catalog_code="A.5.18")
    policies.sweep_expired_exceptions(conn, tenant_id, adm, r_adm)

    policies.create_kri(conn, tenant_id, adm, r_adm, "KRI-01", "Cobertura de conformidade ISO 27001",
                        "cobertura_iso_27001", 80.0, 60.0, 40.0, "maior_melhor",
                        framework_id="fw_iso_27001")
    policies.create_kri(conn, tenant_id, adm, r_adm, "KRI-02", "Planos de ação vencidos",
                        "planos_vencidos", 0.0, 2.0, 5.0, "menor_melhor")
    kris = conn.execute("SELECT id, code FROM kris WHERE tenant_id=? ORDER BY code",
                        (tenant_id,)).fetchall()
    policies.update_kri(conn, tenant_id, adm, r_adm, kris[0]["id"], 72.0)
    policies.update_kri(conn, tenant_id, adm, r_adm, kris[1]["id"], 1.0)

    # --- integração SIEM ------------------------------------------------------
    siem_bridge.ingest_event(conn, tenant_id, adm, r_adm, "vuln_scanner", "VULN-2026-0142",
                             "8 vulnerabilidades de severidade alta em servidores de aplicação",
                             "alta", {"hosts": ["srv-app-01", "srv-app-02"], "total": 8},
                             control_id=ctrl_ids[1])
    siem_bridge.ingest_event(conn, tenant_id, adm, r_adm, "dfir", "DFIR-2026-0007",
                             "Indício de acesso não autorizado em conta privilegiada",
                             "critica", {"conta": "svc-admin", "origem": "externa"},
                             control_id=ctrl_ids[3])
    siem_bridge.ingest_event(conn, tenant_id, adm, r_adm, "siem_alerta", "ALR-2026-8831",
                             "Pico de tentativas de autenticação com falha", "media",
                             {"janela_minutos": 15, "tentativas": 240}, control_id=ctrl_ids[0])

    # --- painel e fechamento --------------------------------------------------
    snap = policies.save_snapshot(conn, tenant_id, adm, r_adm)
    out.update({"program_id": pid, "snapshot": snap,
                "chain": audit_trail.verify_chain(conn, tenant_id)})
    return out