"""Cenários operacionais SOC ponta a ponta (100% sintéticos).

Cada teste segue o fluxo do analista, passo a passo:
ingestão bruta -> normalização -> regra/correlação (+CTI) -> alerta ->
caso com SLA -> playbook (ticket imediato, destrutivo só com aprovação
nominal, sem duplicar passo ao retomar) -> contenção/resolução ->
MTTA/MTTR. Controles negativos provam que ruído não vira caso.
"""
import json
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from ori_vuln_feeds import ExposureContext, load_demo_store  # noqa: E402
from siem_soar import (CaseError, CaseManager, Engine, IndicatorStore,  # noqa: E402
                       SocPipeline, Tenant, TenantEnvironment, TenantStore,
                       TenantUser, RoleAssignment, alert_from_vuln)

BASE = datetime(2026, 12, 25, 10, 0, tzinfo=timezone.utc)


def ts(seconds=0):
    """Timestamp ISO sintético em BASE + seconds."""
    return (BASE + timedelta(seconds=seconds)).isoformat().replace(
        "+00:00", "Z")


class SocE2E(unittest.TestCase):
    """Base: pipeline por tenant com CTI sintético e saída SOAR isolada."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        cti = IndicatorStore()
        cti.ingest_json([
            {"type": "domain", "value": "malicious.example.invalid",
             "confidence": 95, "source": "feed-sintetico"},
            {"type": "ipv4", "value": "203.0.113.10", "confidence": 90,
             "source": "feed-sintetico", "tags": ["bruteforce"]},
        ])
        self.cti = cti
        self.soc = self.make_soc("cliente-a")

    def make_soc(self, tenant, cases=None):
        """SocPipeline novo (correlação limpa) p/ o tenant dado."""
        engine = Engine.from_paths(
            ROOT / "regras", ROOT / "playbooks",
            base_dir=Path(self.tmp.name) / tenant, cti_store=self.cti,
            tenant_id=tenant)
        return SocPipeline(engine, cases)

    def ticket_lines(self, tenant="cliente-a"):
        """Linhas gravadas pelo conector ticket.create do tenant."""
        path = Path(self.tmp.name) / tenant / "ticket_create.jsonl"
        return path.read_text().splitlines() if path.exists() else []

    @staticmethod
    def rule_ids(result):
        """rule_ids dos alertas de um resultado do pipeline."""
        return [a["rule_id"] for a in result["alerts"]]


class TestBruteForce(SocE2E):
    """5 falhas -> correlação -> caso -> aprovação -> bloqueio -> MTTR."""

    def test_ponta_a_ponta_com_aprovacao_e_sla(self):
        # 1) 4 falhas: detecção base, nenhum alerta/caso (sem ruído)
        for i in range(4):
            r = self.soc.ingest({
                "@timestamp": ts(i * 10), "event.action": "logon",
                "event.outcome": "failure", "user.name": "alice",
                "source.ip": "198.51.100.23", "host.name": "srv-01"})
            self.assertEqual(r["alerts"], [])
            self.assertEqual(r["cases"], [])
        # 2) 5ª falha dispara correlação e abre caso high com SLA
        r = self.soc.ingest({
            "@timestamp": ts(40), "event.action": "logon",
            "event.outcome": "failure", "user.name": "alice",
            "source.ip": "198.51.100.23", "host.name": "srv-01"})
        self.assertEqual(self.rule_ids(r), ["corr-bruteforce-001"])
        case_id = r["cases"][0]["case_id"]
        case = self.soc.cases.get(case_id, tenant_id="cliente-a")
        self.assertEqual(case.severity, "high")
        self.assertEqual(case.created_at, BASE + timedelta(seconds=40))
        self.assertEqual(case.sla_state()["ack_deadline"],
                         (BASE + timedelta(minutes=30, seconds=40)).isoformat())
        # 3) playbook: ticket já criado, bloqueio aguardando aprovação
        execution = r["executions"][0]
        self.assertEqual(execution["status"], "paused_approval")
        ticket = [s for s in execution["steps"]
                  if s["id"] == "abrir-ticket"][0]
        self.assertIn(ticket["result"]["status"], ("recorded", "dry_run"))
        pending = self.soc.pending_approvals()
        self.assertEqual([(p["case_id"], p["step_id"]) for p in pending],
                         [(case_id, "bloquear-ip")])
        # 4) analista assume (ack em 10 min) e aprova nominalmente
        self.soc.cases.assign(case_id, "n2.ana", at=BASE + timedelta(minutes=10), tenant_id="cliente-a")
        done = self.soc.approve(case_id, "bloquear-ip", approver="n2.ana",
                                at=BASE + timedelta(minutes=12))
        self.assertEqual(done["status"], "completed")
        statuses = {s["id"]: s["status"] for s in done["steps"]}
        self.assertEqual(statuses["abrir-ticket"], "already_done")
        self.assertEqual(statuses["bloquear-ip"], "ok")
        # retomada NÃO duplicou ticket nem reprocessou evento
        self.assertLessEqual(len(self.ticket_lines()), 1)
        self.assertEqual(self.soc.pending_approvals(), [])
        self.assertEqual(case.status, "contained")
        # 5) resolução em 40 min do alerta -> MTTA/MTTR/SLA exatos
        self.soc.cases.transition(case_id, "resolved", actor="n2.ana",
                                  at=BASE + timedelta(minutes=40, seconds=40), tenant_id="cliente-a")
        metrics = self.soc.cases.metrics(
            tenant_id="cliente-a", now=BASE + timedelta(hours=2))
        self.assertEqual(metrics["mtta"]["mean_minutes"], 9.33)
        self.assertEqual(metrics["mttr"]["mean_minutes"], 40.0)
        self.assertEqual(metrics["sla_compliance_pct"], 100.0)
        self.assertEqual(metrics["open"], 0)

    def test_recusa_nao_executa_e_audita(self):
        for i in range(5):
            r = self.soc.ingest({
                "@timestamp": ts(i * 10), "event.action": "logon",
                "event.outcome": "failure", "user.name": "alice",
                "source.ip": "198.51.100.23", "host.name": "srv-01"})
        case_id = r["cases"][0]["case_id"]
        with self.assertRaises(CaseError):  # aprovador nominal é obrigatório
            self.soc.reject(case_id, "bloquear-ip", approver=" ")
        case = self.soc.reject(case_id, "bloquear-ip", approver="n2.ana",
                               at=BASE + timedelta(minutes=5),
                               reason="IP de NAT corporativo")
        self.assertEqual(case.status, "new")  # nada conteve sem decisão
        self.assertIn("recusado passo bloquear-ip",
                      case.timeline[-1]["detail"])


class TestRansomware(SocE2E):
    """Shadow copy imediato + criptografia em massa por correlação."""

    def test_shadow_copy_critico_isola_com_aprovacao(self):
        r = self.soc.ingest({
            "@timestamp": ts(), "host.name": "ws-01", "user.name": "alice",
            "process.name": "vssadmin.exe",
            "process.command_line": "vssadmin delete shadows /all /quiet"})
        self.assertEqual(self.rule_ids(r), ["ransom-shadow-001"])
        self.assertEqual(r["alerts"][0]["severity"], "critical")
        case_id = r["cases"][0]["case_id"]
        done = self.soc.approve(case_id, "isolar-host", approver="n3.bruno",
                                at=BASE + timedelta(minutes=3))
        self.assertEqual(done["status"], "completed")
        self.assertEqual(self.soc.cases.get(case_id, tenant_id="cliente-a").status, "contained")

    def test_criptografia_em_massa_so_no_limiar(self):
        for i in range(19):
            r = self.soc.ingest({
                "@timestamp": ts(i), "event.action": "file_rename",
                "file.name": f"doc{i}.docx.locked", "file.extension": "locked",
                "host.name": "ws-02", "user.name": "bob"})
            self.assertEqual(r["alerts"], [], f"renomeação {i} não alerta")
        r = self.soc.ingest({
            "@timestamp": ts(19), "event.action": "file_rename",
            "file.name": "doc19.docx.locked", "file.extension": "locked",
            "host.name": "ws-02", "user.name": "bob"})
        self.assertEqual(self.rule_ids(r), ["corr-ransomware-001"])
        self.assertEqual(r["alerts"][0]["context"]["count"], 20)
        self.assertEqual(len(r["alerts"][0]["event_ids"]), 20)


class TestPhishingCti(SocE2E):
    """E-mail -> match CTI -> clique -> correlação crítica -> quarentena."""

    def test_email_clique_cti_e_quarentena(self):
        # 1) entrega: base de correlação + alerta CTI (domínio conhecido)
        r = self.soc.ingest({
            "@timestamp": ts(), "event.action": "email_received",
            "email.from.address": "ataque@malicious.example.invalid",
            "url.full": "http://malicious.example.invalid/login",
            "user.name": "carol", "host.name": "ws-03"})
        self.assertEqual(self.rule_ids(r), ["CTI-001"])
        self.assertTrue(r["alerts"][0]["created_at"].startswith(
            "2026-12-25T10:00:00"))  # relógio do evento, não da leitura
        # 2) clique 5 min depois: regra high + correlação critical + CTI
        r = self.soc.ingest({
            "@timestamp": ts(300), "event.action": "url_click",
            "url.full": "http://malicious.example.invalid/login",
            "email.from.address": "ataque@malicious.example.invalid",
            "user.name": "carol", "host.name": "ws-03"})
        self.assertEqual(self.rule_ids(r), ["phish-clique-001",
                                            "corr-phishing-001", "CTI-001"])
        # 3) caso crítico tem playbook pausado na quarentena do remetente
        crit = [c for c in r["cases"]
                if c["rule_id"] == "corr-phishing-001"][0]
        pending = [p for p in self.soc.pending_approvals()
                   if p["case_id"] == crit["case_id"]]
        self.assertEqual([p["step_id"] for p in pending],
                         ["quarentenar-remetente"])
        done = self.soc.approve(crit["case_id"], "quarentenar-remetente",
                                approver="n2.ana", at=BASE + timedelta(minutes=8))
        self.assertEqual(done["status"], "completed")

    def test_ioc_expirado_e_allowlist_nao_alertam(self):
        store = IndicatorStore()
        store.ingest_json([{"type": "domain", "value": "velho.example.invalid",
                            "confidence": 95, "source": "sintetico",
                            "valid_until": "2020-01-01T00:00:00Z"}])
        store.add_allowlist("domain", "malicious.example.invalid")
        engine = Engine.from_paths(ROOT / "regras", ROOT / "playbooks",
                                   base_dir=self.tmp.name, cti_store=store,
                                   tenant_id="cliente-a")
        soc = SocPipeline(engine)
        r = soc.ingest({"@timestamp": ts(), "event.action": "url_click",
                        "url.full": "http://velho.example.invalid/x",
                        "user.name": "carol"})
        self.assertNotIn("CTI-001", self.rule_ids(r))


class TestExfiltracao(SocE2E):
    """Egresso volumoso externo alerta; interno e pequeno não."""

    def test_egresso_externo_bloqueia_com_aprovacao(self):
        r = self.soc.ingest({
            "@timestamp": ts(), "event.action": "network_connection",
            "source.ip": "10.0.0.5", "destination.ip": "203.0.113.99",
            "destination.port": 443, "network.bytes": 900_000_000,
            "host.name": "srv-01", "user.name": "svc-backup"})
        self.assertEqual(self.rule_ids(r), ["exfil-egresso-001"])
        case_id = r["cases"][0]["case_id"]
        done = self.soc.approve(case_id, "bloquear-destino",
                                approver="n3.bruno",
                                at=BASE + timedelta(minutes=6))
        block = [s for s in done["steps"] if s["id"] == "bloquear-destino"][0]
        self.assertEqual(block["result"]["status"], "dry_run")
        self.assertIn("203.0.113.99", block["result"]["would_block"])

    def test_controles_negativos(self):
        for destino, bytes_ in (("10.0.0.9", 900_000_000),   # interno
                                ("203.0.113.99", 1_000_000)):  # pequeno
            r = self.soc.ingest({
                "@timestamp": ts(), "event.action": "network_connection",
                "source.ip": "10.0.0.5", "destination.ip": destino,
                "network.bytes": bytes_, "host.name": "srv-01"})
            self.assertEqual(r["alerts"], [])


class TestCloudKey(SocE2E):
    """CloudTrail CreateAccessKey -> AttachUserPolicy -> desativar chave."""

    def test_chave_e_escalada_iam(self):
        r = self.soc.ingest({
            "eventTime": ts(), "eventName": "CreateAccessKey",
            "eventSource": "iam.amazonaws.com",
            "userIdentity": {"userName": "dave", "type": "IAMUser"},
            "sourceIPAddress": "198.51.100.7", "awsRegion": "sa-east-1"})
        self.assertEqual(self.rule_ids(r), ["cloud-chave-001"])
        self.assertEqual(r["alerts"][0]["context"]["cloud.provider"], "aws")
        r = self.soc.ingest({
            "eventTime": ts(180), "eventName": "AttachUserPolicy",
            "eventSource": "iam.amazonaws.com",
            "userIdentity": {"userName": "dave"},
            "sourceIPAddress": "198.51.100.7", "awsRegion": "sa-east-1"})
        self.assertEqual(self.rule_ids(r), ["corr-cloud-chave-001"])
        case_id = r["cases"][0]["case_id"]
        done = self.soc.approve(case_id, "desativar-chave",
                                approver="n3.bruno",
                                at=BASE + timedelta(minutes=9))
        step = [s for s in done["steps"] if s["id"] == "desativar-chave"][0]
        self.assertEqual(step["result"]["params"]["user"], "dave")


class TestOt(SocE2E):
    """Escrita Modbus em texto livre e estruturada; leitura não alerta."""

    def test_texto_livre_extrai_host_e_isola(self):
        r = self.soc.ingest(
            "2026-12-25T10:00:00Z plc-01 modbus write coil register=40001 "
            "value=1 src=10.0.0.9 user=operador")
        self.assertEqual(self.rule_ids(r), ["ot-escrita-001"])
        self.assertEqual(r["event"]["host.name"], "plc-01")
        self.assertEqual(r["event"]["network.protocol"], "modbus")
        case_id = r["cases"][0]["case_id"]
        self.assertEqual([p["step_id"] for p in self.soc.pending_approvals()],
                         ["isolar-origem"])
        done = self.soc.approve(case_id, "isolar-origem", approver="n3.bruno",
                                at=BASE + timedelta(minutes=4))
        self.assertEqual(done["status"], "completed")

    def test_leitura_ot_nao_alerta(self):
        r = self.soc.ingest(
            "2026-12-25T10:00:00Z plc-01 modbus read holding registers "
            "src=10.0.0.9 user=operador")
        self.assertEqual(r["alerts"], [])


class TestVulnKev(SocE2E):
    """KEV+EPSS+CVSS -> ranking -> alerta/caso -> remediação SOAR."""

    def test_kev_vira_caso_priorizado_com_sla_curto(self):
        ranked = load_demo_store().ranked(
            ExposureContext("internet", "critical"), now=BASE)
        record, assessment = ranked[0]
        self.assertTrue(record.kev)
        self.assertGreater(assessment.score, ranked[1][1].score)
        alert = alert_from_vuln(record, assessment, tenant_id="cliente-a",
                                asset="srv-web-01", at=BASE)
        self.assertEqual(alert.rule_id, "VULN-KEV-001")
        self.assertEqual(alert.severity, "critical")
        case, created = self.soc.cases.open_case(alert)
        self.assertTrue(created)
        # reabrir o mesmo alerta não duplica caso nem reinicia SLA
        again, created = self.soc.cases.open_case(alert)
        self.assertEqual((again.id, created), (case.id, False))
        # playbook de remediação roda sem aprovação destrutiva
        execution = self.soc.engine.executor.run(
            next(p for p in self.soc.engine.playbooks
                 if p.id == "pb-vuln-kev"), alert)
        self.assertEqual(execution.status, "completed")
        self.soc.cases.record_execution(case.id, execution.to_dict(), at=BASE, tenant_id="cliente-a")
        self.assertLessEqual(assessment.sla_days, 7)


class TestSlaMttr(SocE2E):
    """Fila mista: estouro de SLA, falso positivo fora do MTTR, reabertura."""

    def _case(self, severity, minute):
        alert = {"id": f"al-{severity}-{minute}", "rule_id": "r",
                 "title": severity, "severity": severity,
                 "tenant_id": "cliente-a",
                 "created_at": (BASE + timedelta(minutes=minute)).isoformat()}
        return self.soc.cases.open_case(alert)[0]

    def test_metricas_e_estouro(self):
        rapido = self._case("critical", 0)     # ack 5, resolve 60
        lento = self._case("high", 0)          # ack estoura (30), resolve 600
        fp = self._case("medium", 0)           # falso positivo: fora do MTTR
        self.soc.cases.assign(rapido.id, "n2", at=BASE + timedelta(minutes=5), tenant_id="cliente-a")
        self.soc.cases.transition(rapido.id, "resolved",
                                  at=BASE + timedelta(minutes=60), tenant_id="cliente-a")
        self.soc.cases.assign(lento.id, "n2", at=BASE + timedelta(minutes=90), tenant_id="cliente-a")
        self.soc.cases.transition(lento.id, "resolved",
                                  at=BASE + timedelta(minutes=600), tenant_id="cliente-a")
        self.soc.cases.transition(fp.id, "false_positive",
                                  at=BASE + timedelta(minutes=30), tenant_id="cliente-a")
        metrics = self.soc.cases.metrics(tenant_id="cliente-a",
                                         now=BASE + timedelta(hours=12))
        self.assertEqual(metrics["total"], 3)
        self.assertEqual(metrics["mttr"]["count"], 2)
        self.assertEqual(metrics["mttr"]["mean_minutes"], 330.0)
        self.assertEqual(metrics["breached_case_ids"], [lento.id])
        self.assertEqual(metrics["sla_compliance_pct"], 50.0)

    def test_transicao_invalida_e_reabertura(self):
        case = self._case("low", 0)
        with self.assertRaises(CaseError):
            self.soc.cases.transition(case.id, "closed",
                                      at=BASE + timedelta(minutes=1), tenant_id="cliente-a")
        self.soc.cases.transition(case.id, "resolved",
                                  at=BASE + timedelta(minutes=10), tenant_id="cliente-a")
        reopened = self.soc.cases.transition(
            case.id, "in_progress", at=BASE + timedelta(minutes=20),
            note="reincidência", tenant_id="cliente-a")
        self.assertIsNone(reopened.resolved_at)


class TestMultiTenant(SocE2E):
    """Mesmo ataque em 2 clientes: correlação, casos e métricas isolados."""

    def test_isolamento_ponta_a_ponta(self):
        cases = CaseManager()
        soc_a = self.make_soc("cliente-a", cases)
        soc_b = self.make_soc("cliente-b", cases)
        # 4 falhas em A + 4 em B: nenhum limiar fecha misturando clientes
        for soc in (soc_a, soc_b):
            for i in range(4):
                r = soc.ingest({
                    "@timestamp": ts(i * 10), "event.action": "logon",
                    "event.outcome": "failure", "user.name": "alice",
                    "source.ip": "198.51.100.23", "host.name": "srv-01"})
                self.assertEqual(r["alerts"], [])
        # 5ª só em A dispara só em A
        r = soc_a.ingest({
            "@timestamp": ts(40), "event.action": "logon",
            "event.outcome": "failure", "user.name": "alice",
            "source.ip": "198.51.100.23", "host.name": "srv-01"})
        case_id = r["cases"][0]["case_id"]
        self.assertEqual(cases.metrics(tenant_id="cliente-a")["total"], 1)
        self.assertEqual(cases.metrics(tenant_id="cliente-b")["total"], 0)
        with self.assertRaises(CaseError):  # B não enxerga caso de A
            cases.get(case_id, tenant_id="cliente-b")
        # evento carimbado de outro tenant é recusado pelo engine de B
        with self.assertRaises(ValueError):
            soc_b.ingest({"@timestamp": ts(), "event.action": "logon",
                          "event.outcome": "failure", "user.name": "alice",
                          "source.ip": "198.51.100.23",
                          "ori.tenant_id": "cliente-a"})
        # e o TenantStore confirma: analista de A não lista casos de B
        store = TenantStore(master_key=b"k" * 32)
        store.create_tenant(Tenant("cliente-a", "A", ("prod",)))
        store.create_tenant(Tenant("cliente-b", "B", ("prod",)))
        store.add_user(TenantUser("n2", "Analista", mfa_enrolled=True))
        store.assign(RoleAssignment("n2", "analyst_n2", "cliente-a"))
        n2 = store.principal("n2", mfa_verified=True)
        store.put(n2, TenantEnvironment("cliente-a", "prod"), "cases",
                  cases.get(case_id, tenant_id="cliente-a").to_dict())
        self.assertEqual(len(store.list(
            n2, TenantEnvironment("cliente-a", "prod"), "cases")), 1)
        with self.assertRaises(Exception):
            store.list(n2, TenantEnvironment("cliente-b", "prod"), "cases")


class TestQuarentena(SocE2E):
    """Registro inválido não derruba o lote nem abre caso."""

    def test_lote_misto(self):
        results = self.soc.process_many([
            "{quebrado",
            {"@timestamp": ts(), "event.action": "logon",
             "event.outcome": "success", "user.name": "alice",
             "source.ip": "10.0.0.5", "host.name": "srv-01"},
        ])
        self.assertTrue(results[0]["quarantined"] or results[0]["alerts"] == [])
        self.assertEqual(results[1]["alerts"], [])
        self.assertEqual(self.soc.cases.metrics(tenant_id="cliente-a")["total"], 0)
        json.dumps(results, default=str)  # resultado serializável p/ API


if __name__ == "__main__":
    unittest.main()
