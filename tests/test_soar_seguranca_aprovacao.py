"""Segurança SOAR/aprovação: cenários passo a passo (bypass, dry-run,
rollback, conectores simulados, ações destrutivas e auditoria).

Cada teste é um cenário de ataque/erro operacional contra o executor
de playbooks e os conectores, com o comportamento seguro esperado.
Offline, sintético, sem rede (webhook só dry-run/validação).
"""
from __future__ import annotations

import json
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from siem_soar.connectors import (  # noqa: E402
    BlocklistConnector, ConnectorError, FileConnector, WebhookConnector,
    default_registry)
from siem_soar.models import Alert  # noqa: E402
from siem_soar.playbooks import (  # noqa: E402
    Approval, Playbook, PlaybookError, PlaybookExecutor, load_playbooks)

DOC_IP = "203.0.113.10"


def make_alert(alert_id="al-1", ip=DOC_IP, severity="high"):
    alert = Alert(rule_id="corr-bruteforce-001", title="Força bruta",
                  severity=severity, event_ids=["e1"],
                  context={"source": {"ip": ip},
                           "user": {"name": "alice"},
                           "host": {"name": "srv-01"}})
    alert.id = alert_id
    return alert


def pb(steps, playbook_id="pb-teste"):
    return Playbook.from_dict({"id": playbook_id, "name": "PB", "steps": steps})


BLOCK = {"id": "bloquear", "action": "firewall.block_ip",
         "params": {"ip": "{{ alert.context.source.ip }}", "minutes": 60}}


class TestAprovacaoDestrutiva(unittest.TestCase):
    """Ação destrutiva nunca executa sem aprovação, mesmo sem a flag."""

    def test_destrutivo_sem_flag_pausa_e_nao_grava(self):
        with tempfile.TemporaryDirectory() as tmp:
            registry = default_registry(dry_run=False, base_dir=tmp)
            execution = PlaybookExecutor(registry).run(pb([BLOCK]), make_alert())
            self.assertEqual(execution.status, "paused_approval")
            step = execution.steps[0]
            self.assertEqual(step["status"], "awaiting_approval")
            self.assertEqual(step["approval_required"], "acao_destrutiva")
            self.assertFalse((Path(tmp) / "blocklist.txt").exists())

    def test_destrutivo_com_flag_false_explicita_tambem_pausa(self):
        step = {**BLOCK, "requires_approval": False}
        with tempfile.TemporaryDirectory() as tmp:
            registry = default_registry(dry_run=False, base_dir=tmp)
            execution = PlaybookExecutor(registry).run(pb([step]), make_alert())
            self.assertEqual(execution.status, "paused_approval")

    def test_conector_customizado_destrutivo_exige_aprovacao(self):
        class Kill:
            destructive = True
            dry_run = False
            calls = 0

            def run(self, params):
                self.calls += 1
                return {"ok": True}

        kill = Kill()
        execution = PlaybookExecutor({"custom.kill": kill}).run(
            pb([{"id": "k", "action": "custom.kill"}]), make_alert())
        self.assertEqual(execution.status, "paused_approval")
        self.assertEqual(kill.calls, 0)

    def test_aprovacao_vinculada_executa_e_audita_aprovador(self):
        with tempfile.TemporaryDirectory() as tmp:
            registry = default_registry(dry_run=False, base_dir=tmp)
            approval = Approval("pb-teste", "bloquear", "al-1",
                                approver="n3.maria", reason="confirmado")
            execution = PlaybookExecutor(registry).run(
                pb([BLOCK]), make_alert(), approvals=[approval])
            self.assertEqual(execution.status, "completed")
            step = execution.steps[0]
            self.assertEqual(step["approval"]["approver"], "n3.maria")
            self.assertEqual(step["approval"]["scope"], "alert")
            self.assertIn(DOC_IP, (Path(tmp) / "blocklist.txt").read_text())

    def test_aprovacao_de_outro_alerta_playbook_ou_vencida_nao_libera(self):
        casos = [
            Approval("pb-teste", "bloquear", "al-OUTRO", approver="n3"),
            Approval("pb-outro", "bloquear", "al-1", approver="n3"),
            Approval("pb-teste", "outro-passo", "al-1", approver="n3"),
            Approval("pb-teste", "bloquear", "al-1", approver="n3",
                     expires_at=datetime.now(timezone.utc) - timedelta(minutes=1)),
        ]
        for approval in casos:
            with tempfile.TemporaryDirectory() as tmp:
                registry = default_registry(dry_run=False, base_dir=tmp)
                execution = PlaybookExecutor(registry).run(
                    pb([BLOCK]), make_alert(), approvals=[approval])
                self.assertEqual(execution.status, "paused_approval", approval)
                self.assertFalse((Path(tmp) / "blocklist.txt").exists())

    def test_aprovacao_sem_aprovador_recusada_na_construcao(self):
        with self.assertRaises(PlaybookError):
            Approval("pb", "passo", "al-1", approver="  ")

    def test_aprovacao_uso_unico_nao_libera_segundo_alerta(self):
        """--aprovar bloquear não pode bloquear todos os IPs do lote."""
        with tempfile.TemporaryDirectory() as tmp:
            registry = default_registry(dry_run=True, base_dir=tmp)
            executor = PlaybookExecutor(registry)
            first = executor.run(pb([BLOCK]), make_alert("al-1"),
                                 approved_steps=["bloquear"],
                                 approved_by="n3.maria")
            second = executor.run(pb([BLOCK]), make_alert("al-2", "203.0.113.11"),
                                  approved_steps=["bloquear"],
                                  approved_by="n3.maria")
            self.assertEqual(first.status, "completed")
            self.assertEqual(second.status, "paused_approval")

    def test_aprovacao_qualificada_por_playbook_e_alerta(self):
        with tempfile.TemporaryDirectory() as tmp:
            registry = default_registry(dry_run=True, base_dir=tmp)
            executor = PlaybookExecutor(registry)
            wrong = executor.run(pb([BLOCK]), make_alert("al-1"),
                                 approved_steps=["pb-teste/bloquear/al-9"])
            right = executor.run(pb([BLOCK]), make_alert("al-1"),
                                 approved_steps=["pb-teste/bloquear/al-1"])
            self.assertEqual(wrong.status, "paused_approval")
            self.assertEqual(right.status, "completed")

    def test_pausa_nao_executa_passos_seguintes(self):
        calls = []

        class Spy:
            def run(self, params):
                calls.append(params)
                return {"ok": True}

        execution = PlaybookExecutor(
            {"firewall.block_ip": Spy(), "depois": Spy()}).run(
            pb([BLOCK, {"id": "depois", "action": "depois"}]), make_alert())
        self.assertEqual(execution.status, "paused_approval")
        self.assertEqual(len(execution.steps), 1)
        self.assertEqual(calls, [])


class TestValidacaoFailClosed(unittest.TestCase):
    """YAML ambíguo/errado recusa o playbook; nunca interpreta a favor."""

    def test_requires_approval_texto_recusado(self):
        for value in ("false", "nao", "true", 0, 1):
            with self.assertRaises(PlaybookError, msg=repr(value)):
                pb([{**BLOCK, "requires_approval": value}])

    def test_on_error_typo_recusado(self):
        with self.assertRaises(PlaybookError):
            pb([{"id": "a", "action": "enrich.ip", "on_error": "stop!"}])

    def test_retries_absurdo_recusado(self):
        for value in (-1, 6, 10 ** 6, "3", True, 1.5):
            with self.assertRaises(PlaybookError, msg=repr(value)):
                pb([{"id": "a", "action": "enrich.ip", "retries": value}])

    def test_id_passo_duplicado_recusado(self):
        # Duplicado faria uma aprovação liberar dois bloqueios.
        with self.assertRaises(PlaybookError):
            pb([BLOCK, {**BLOCK, "params": {"ip": "203.0.113.99"}}])

    def test_trigger_e_steps_invalidos_recusados(self):
        for data in (
                {"id": "p", "trigger": "x", "steps": [{"action": "enrich.ip"}]},
                {"id": "p", "steps": []},
                {"id": "p", "steps": "abc"},
                {"id": "p", "steps": [{"action": 123}]},
                {"id": "p", "steps": [{"action": "enrich.ip", "params": "x"}]},
                {"id": "p", "trigger": {"min_severity": "banana"},
                 "steps": [{"action": "enrich.ip"}]},
                {"id": "../p", "steps": [{"action": "enrich.ip"}]}):
            with self.assertRaises(PlaybookError, msg=str(data)):
                Playbook.from_dict(data)

    def test_playbook_sem_id_nao_e_ignorado_em_silencio(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "pb.yml"
            path.write_text("name: X\nsteps:\n  - {action: enrich.ip}\n")
            with self.assertRaises(PlaybookError):
                load_playbooks([tmp])

    def test_playbooks_entregues_carregam_e_destrutivos_sinalizados(self):
        from siem_soar.playbooks import DESTRUCTIVE_ACTIONS
        playbooks = load_playbooks([ROOT / "playbooks"])
        self.assertGreaterEqual(len(playbooks), 3)
        registry = default_registry(dry_run=True, base_dir="/tmp")
        for playbook in playbooks:
            for step in playbook.steps:
                self.assertIn(step["action"], registry,
                              f"{playbook.id}/{step.get('id')}")
                if step["action"] in DESTRUCTIVE_ACTIONS:
                    self.assertTrue(step.get("requires_approval"),
                                    f"{playbook.id}/{step.get('id')}")


class TestDryRunTotal(unittest.TestCase):
    """Dry-run não grava arquivo, não bloqueia, não isola, não envia."""

    def test_dry_run_nao_grava_ticket_nem_blocklist(self):
        steps = [
            {"id": "ticket", "action": "ticket.create",
             "params": {"titulo": "caso"}},
            {**BLOCK, "requires_approval": True},
        ]
        with tempfile.TemporaryDirectory() as tmp:
            registry = default_registry(dry_run=True, base_dir=tmp)
            execution = PlaybookExecutor(registry).run(
                pb(steps), make_alert(), approved_steps=["bloquear"])
            self.assertEqual(execution.status, "completed")
            self.assertEqual(list(Path(tmp).iterdir()), [])
            results = {s["id"]: s["result"]["status"] for s in execution.steps}
            self.assertEqual(results, {"ticket": "dry_run",
                                       "bloquear": "dry_run"})

    def test_file_connector_direto_nasce_em_dry_run(self):
        with tempfile.TemporaryDirectory() as tmp:
            result = FileConnector("ticket.create", tmp).run({"titulo": "x"})
            self.assertEqual(result["status"], "dry_run")
            self.assertEqual(list(Path(tmp).iterdir()), [])

    def test_webhook_dry_run_valida_configuracao_sem_rede(self):
        with patch("siem_soar.connectors.urllib.request.urlopen",
                   side_effect=AssertionError("não deveria conectar")):
            ok = WebhookConnector(dry_run=True).run(
                {"url": "https://hooks.exemplo.invalid/soc", "text": "oi",
                 "token_env": "SOC_WEBHOOK_TOKEN"})
            self.assertEqual(ok["status"], "dry_run")
            for params in ({"url": "http://hooks.exemplo.invalid/soc"},
                           {"url": "https://127.0.0.1/admin"},
                           {"url": "https://user:pass@hooks.exemplo.invalid/x"},
                           {"url": "https://hooks.exemplo.invalid/x",
                            "token_env": "AWS_SECRET_ACCESS_KEY"},
                           {"text": "sem url"}):
                with self.assertRaises(ConnectorError, msg=str(params)):
                    WebhookConnector(dry_run=True).run(params)

    def test_simulado_fora_do_dry_run_falha_fechado_sem_fingir_fila(self):
        with tempfile.TemporaryDirectory() as tmp:
            registry = default_registry(dry_run=False, base_dir=tmp)
            for action, params in (
                    ("host.isolate", {"host": "srv-01"}),
                    ("iam.disable_user", {"user": "alice"}),
                    ("iam.disable_access_key", {"user": "alice"}),
                    ("email.quarantine", {"sender": "spam@exemplo.invalid"})):
                with self.assertRaises(ConnectorError, msg=action):
                    registry[action].run(params)

    def test_simulado_valida_alvo(self):
        with tempfile.TemporaryDirectory() as tmp:
            registry = default_registry(dry_run=True, base_dir=tmp)
            for action, params in (
                    ("host.isolate", {"host": "../../etc/passwd"}),
                    ("host.isolate", {"host": "a\nb"}),
                    ("host.isolate", {"host": {"x": 1}}),
                    ("iam.disable_user", {"user": ""}),
                    ("email.quarantine", {"sender": "a b c"})):
                with self.assertRaises(ConnectorError, msg=f"{action} {params}"):
                    registry[action].run(params)


class TestRollbackEIdempotencia(unittest.TestCase):
    """Retomada não duplica; falha desfaz; rollback manual reversível."""

    def test_retomada_apos_aprovacao_nao_duplica_ticket(self):
        steps = [
            {"id": "ticket", "action": "ticket.create",
             "params": {"titulo": "caso"}},
            {**BLOCK, "requires_approval": True},
        ]
        with tempfile.TemporaryDirectory() as tmp:
            registry = default_registry(dry_run=False, base_dir=tmp)
            executor = PlaybookExecutor(registry)
            first = executor.run(pb(steps), make_alert())
            second = executor.run(pb(steps), make_alert(),
                                  approved_steps=["bloquear"],
                                  approved_by="n3")
            self.assertEqual(first.status, "paused_approval")
            self.assertEqual(second.status, "completed")
            self.assertEqual(second.steps[0]["status"], "already_done")
            tickets = (Path(tmp) / "ticket_create.jsonl").read_text()
            self.assertEqual(len(tickets.splitlines()), 1)

    def test_falha_posterior_desfaz_bloqueio(self):
        class Fail:
            def run(self, params):
                raise RuntimeError("boom")

        steps = [{**BLOCK, "requires_approval": True,
                  "rollback": {"action": "firewall.unblock_ip",
                               "params": {"ip": DOC_IP}}},
                 {"id": "explode", "action": "fail"}]
        with tempfile.TemporaryDirectory() as tmp:
            registry = default_registry(dry_run=False, base_dir=tmp)
            registry["fail"] = Fail()
            execution = PlaybookExecutor(registry).run(
                pb(steps), make_alert(), approved_steps=["bloquear"])
            self.assertEqual(execution.status, "failed")
            block_step = execution.steps[0]
            self.assertEqual(block_step["rollback"]["status"], "ok")
            self.assertNotIn(DOC_IP,
                             (Path(tmp) / "blocklist.txt").read_text())

    def test_rollback_manual_e_reexecucao(self):
        with tempfile.TemporaryDirectory() as tmp:
            registry = default_registry(dry_run=False, base_dir=tmp)
            executor = PlaybookExecutor(registry)
            alert = make_alert()
            execution = executor.run(pb([BLOCK]), alert,
                                     approved_steps=["bloquear"])
            self.assertIn(DOC_IP, (Path(tmp) / "blocklist.txt").read_text())
            rolled = executor.rollback_execution(execution, alert)
            self.assertEqual(rolled.status, "rolled_back")
            self.assertNotIn(DOC_IP, (Path(tmp) / "blocklist.txt").read_text())
            # A aprovação consumida não reaplica: exige aprovação nova.
            denied = executor.run(pb([BLOCK]), alert,
                                  approved_steps=["bloquear"])
            self.assertEqual(denied.status, "paused_approval")
            again = executor.run(pb([BLOCK]), alert,
                                 approved_steps=["pb-teste/bloquear/al-1"],
                                 approved_by="n3")
            self.assertEqual(again.status, "completed")
            self.assertIn(DOC_IP, (Path(tmp) / "blocklist.txt").read_text())

    def test_blocklist_ttl_expira_e_prune_remove(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "blocklist.txt"
            connector = BlocklistConnector(dry_run=False, path=path)
            result = connector.run({"ip": DOC_IP, "minutes": 60})
            self.assertIn("expires=", result["entry"])
            # Reescreve com expiração no passado e poda.
            path.write_text(result["entry"].replace(
                result["expires_at"], "2020-01-01T00:00:00+00:00") + "\n")
            pruned = connector.prune_expired()
            self.assertEqual(pruned["removed"], 1)
            self.assertEqual(path.read_text(), "")

    def test_blocklist_rebloqueio_atualiza_ttl_sem_duplicar(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "blocklist.txt"
            connector = BlocklistConnector(dry_run=False, path=path)
            connector.run({"ip": DOC_IP, "minutes": 30})
            updated = connector.run({"ip": DOC_IP, "minutes": 120})
            self.assertTrue(updated["updated"])
            lines = path.read_text().splitlines()
            self.assertEqual(len(lines), 1)
            self.assertIn("ttl=120m", lines[0])


class TestConectoresDestrutivos(unittest.TestCase):
    """Blocklist/webhook/arquivo: injeção, SSRF, segredo, alvo interno."""

    def test_blocklist_recusa_internos_especiais_e_mapped(self):
        connector = BlocklistConnector(dry_run=True)
        for ip in ("10.0.0.1", "127.0.0.1", "192.168.0.1", "169.254.169.254",
                   "100.64.0.1", "198.18.0.1", "255.255.255.255", "0.0.0.0",
                   "::1", "fe80::1", "fe80::1%eth0", "::ffff:10.0.0.1",
                   "224.0.0.1", "999.1.1.1", ""):
            with self.assertRaises(ConnectorError, msg=ip):
                connector.run({"ip": ip})

    def test_blocklist_minutes_invalido_e_connector_error(self):
        connector = BlocklistConnector(dry_run=True)
        for minutes in (-5, 0, 10 ** 9, "abc", True, 1.5, None):
            with self.assertRaises(ConnectorError, msg=repr(minutes)):
                connector.run({"ip": DOC_IP, "minutes": minutes})

    def test_blocklist_motivo_nao_injeta_segunda_linha(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "blocklist.txt"
            BlocklistConnector(dry_run=False, path=path).run(
                {"ip": DOC_IP, "reason": "x\n8.8.8.8 # ttl=9999m injetado"})
            lines = path.read_text().splitlines()
            self.assertEqual(len(lines), 1)
            self.assertTrue(lines[0].startswith(DOC_IP))

    def test_blocklist_dedup_exato_nao_substring(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "blocklist.txt"
            connector = BlocklistConnector(dry_run=False, path=path)
            connector.run({"ip": "11.2.3.40"})
            connector.run({"ip": "1.2.3.4"})
            self.assertEqual(len(path.read_text().splitlines()), 2)

    def test_arquivo_redige_segredo_e_contem_no_base(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp) / "base"
            base.mkdir()
            result = FileConnector(str(Path(tmp) / "fora"), base_dir=base,
                                   dry_run=False).run(
                {"titulo": "x", "api_key": "SEGREDO", "nested": {"token": "T"}})
            self.assertTrue(Path(result["path"]).resolve()
                            .is_relative_to(base.resolve()))
            content = Path(result["path"]).read_text()
            self.assertNotIn("SEGREDO", content)
            self.assertIn("[redigido]", content)


class TestAuditoria(unittest.TestCase):
    """Trilha completa e sem segredo/contexto bruto vazando p/ fora."""

    def test_execucao_tem_id_horarios_params_sanitizados(self):
        steps = [{"id": "ticket", "action": "ticket.create",
                  "params": {"titulo": "caso", "api_key": "SEGREDO"}}]
        with tempfile.TemporaryDirectory() as tmp:
            registry = default_registry(dry_run=False, base_dir=tmp)
            execution = PlaybookExecutor(registry).run(pb(steps), make_alert())
            data = execution.to_dict()
            self.assertTrue(data["id"].startswith("exec-"))
            self.assertTrue(data["started_at"] and data["finished_at"])
            step = data["steps"][0]
            self.assertEqual(step["params"]["api_key"], "[redigido]")
            self.assertIn("duration_ms", step)
            self.assertFalse(step["dry_run"])
            self.assertNotIn("SEGREDO", json.dumps(data))
            self.assertNotIn("_params", json.dumps(data))

    def test_conector_recebe_so_resumo_do_alerta(self):
        seen = {}

        class Spy:
            def run(self, params):
                seen.update(params)
                return {"ok": True}

        PlaybookExecutor({"spy": Spy()}).run(
            pb([{"id": "s", "action": "spy"}]), make_alert())
        self.assertEqual(set(seen["alert"]),
                         {"id", "rule_id", "title", "severity",
                          "tenant_id", "environment"})

    def test_webhook_payload_sem_contexto_bruto(self):
        result = WebhookConnector(dry_run=True).run({
            "url": "https://hooks.exemplo.invalid/soc", "text": "oi",
            "alert": {"id": "al-1", "severity": "high",
                      "context": {"user": {"name": "alice"}}}})
        self.assertNotIn("context", result["payload"]["alert"])


class TestMvpSimulado(unittest.TestCase):
    """MVP stdlib: aprovação uso único, playbook desconhecido audita."""

    def test_aprovacao_mvp_uso_unico_entre_alertas(self):
        sys.path.insert(0, str(ROOT / "src"))
        import siem_soar_mvp as mvp

        runner = mvp.PlaybookRunner()
        base = {"playbook": "pb_brute_force", "entity": {"source_ip": DOC_IP}}
        first = runner.run({**base, "alert_id": "A1"}, execute=True,
                           approved=("block_ip",), approved_by="n3")
        second = runner.run({**base, "alert_id": "A2"}, execute=True,
                            approved=("block_ip",), approved_by="n3")
        by = lambda recs: {r["action"]: r["status"] for r in recs}
        self.assertEqual(by(first)["block_ip"], "executed_simulated")
        self.assertEqual(by(second)["block_ip"], "pending_approval")
        block = [r for r in first if r["action"] == "block_ip"][0]
        self.assertEqual(block["approved_by"], "n3")

    def test_playbook_desconhecido_mvp_vira_erro_auditado(self):
        import siem_soar_mvp as mvp

        records = mvp.PlaybookRunner().run(
            {"alert_id": "A1", "playbook": "pb_inexistente", "entity": {}},
            execute=True)
        self.assertEqual(records[0]["status"], "error_unknown_playbook")


class TestSocPipelineAprovacao(unittest.TestCase):
    """Aprovação por caso: só passo pendente, vinculada ao alerta."""

    def _soc_com_caso_pendente(self, tmp):
        from siem_soar import Engine, SocPipeline
        engine = Engine.from_paths(ROOT / "regras", ROOT / "playbooks",
                                   dry_run=True, base_dir=tmp)
        soc = SocPipeline(engine)
        result = None
        for i in range(5):
            result = soc.ingest({
                "@timestamp": f"2026-12-25T10:00:{i * 10:02d}Z",
                "event.action": "logon", "event.outcome": "failure",
                "user.name": "alice", "source.ip": DOC_IP,
                "host.name": "srv-01"})
        return soc, result["cases"][0]["case_id"]

    def test_aprovar_passo_que_nao_esta_pendente_recusa(self):
        from siem_soar import CaseError
        with tempfile.TemporaryDirectory() as tmp:
            soc, case_id = self._soc_com_caso_pendente(tmp)
            for step_id in ("abrir-ticket", "isolar-host", "inventado"):
                with self.assertRaises(CaseError, msg=step_id):
                    soc.approve(case_id, step_id, approver="n2.ana")
            # pendência intacta após tentativas inválidas
            self.assertEqual(
                [p["step_id"] for p in soc.pending_approvals()],
                ["bloquear-ip"])
            done = soc.approve(case_id, "bloquear-ip", approver="n2.ana")
            self.assertEqual(done["status"], "completed")
            step = [s for s in done["steps"] if s["id"] == "bloquear-ip"][0]
            self.assertEqual(step["approval"]["scope"], "alert")
            self.assertEqual(step["approval"]["approver"], "n2.ana")


if __name__ == "__main__":
    unittest.main()
