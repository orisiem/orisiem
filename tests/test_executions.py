"""Testes do executor persistente de playbooks (offline)."""
from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from orisiem.errors import ConnectorError
from orisiem.executions import ExecutionStore, PersistentRunner
from orisiem.models import Alert
from orisiem.soar import ActionRegistry, Playbook, Step


def build_registry() -> tuple[ActionRegistry, list]:
    """Registro com uma acao de teste que anota os parametros recebidos."""
    calls: list = []
    registry = ActionRegistry(dry_run=True)

    def handler(params: dict) -> dict:
        calls.append(params)
        return {"status": "ok"}

    registry.register("notify.log", handler)
    return registry, calls


def make_playbook(approval: bool = True) -> Playbook:
    """Playbook de 2 ou 3 passos, com passo de aprovacao opcional."""
    steps = [Step(id="s1", action="notify.log", params={"text": "{{ alert.title }}"})]
    if approval:
        steps.append(Step(id="s2", action="notify.log", params={"text": "aprovar"},
                          requires_approval=True))
    steps.append(Step(id="s3", action="notify.log", params={"text": "fim"}))
    return Playbook(id="pb", title="t", trigger={}, steps=tuple(steps))


def make_alert() -> Alert:
    """Alerta sintetico para os testes."""
    return Alert(rule_id="r1", title="alerta", severity="high", event_ids=("e1",))


class TestPersistentRunner(unittest.TestCase):
    """Fluxo com estado persistido e retomada."""

    def test_executa_sem_aprovacao(self):
        """Playbook sem passo de aprovacao termina em ok."""
        registry, calls = build_registry()
        runner = PersistentRunner(registry, ExecutionStore(), tenant_id="t1")
        out = runner.start(make_playbook(approval=False), make_alert())
        self.assertEqual(out["status"], "ok")
        self.assertEqual(len(calls), 2)
        self.assertEqual(calls[0]["text"], "alerta")

    def test_pausa_em_aprovacao(self):
        """Passo com requires_approval pausa antes de executar."""
        registry, calls = build_registry()
        runner = PersistentRunner(registry, ExecutionStore(), tenant_id="t1")
        out = runner.start(make_playbook(), make_alert())
        self.assertEqual(out["status"], "paused_approval")
        self.assertEqual(len(calls), 1)
        self.assertEqual(out["trail"][-1]["status"], "awaiting_approval")
        self.assertEqual(out["current_step"], 1)

    def test_aprova_e_retoma(self):
        """approve registra o passo e retoma ate o fim."""
        registry, calls = build_registry()
        runner = PersistentRunner(registry, ExecutionStore(), tenant_id="t1")
        started = runner.start(make_playbook(), make_alert())
        done = runner.approve(make_playbook(), started["id"], "s2")
        self.assertEqual(done["status"], "ok")
        self.assertEqual(len(calls), 3)
        self.assertEqual(done["trail"][-1]["step"], "s3")
        self.assertIn("s2", done["approved"])

    def test_aprovar_passo_desconhecido(self):
        """Passo que nao existe no playbook levanta ConnectorError."""
        registry, _ = build_registry()
        runner = PersistentRunner(registry, ExecutionStore(), tenant_id="t1")
        started = runner.start(make_playbook(), make_alert())
        with self.assertRaises(ConnectorError):
            runner.approve(make_playbook(), started["id"], "zzz")

    def test_aprovar_execucao_desconhecida(self):
        """Execucao inexistente levanta ConnectorError."""
        registry, _ = build_registry()
        runner = PersistentRunner(registry, ExecutionStore(), tenant_id="t1")
        with self.assertRaises(ConnectorError):
            runner.approve(make_playbook(), "nao-existe", "s2")

    def test_isolamento_por_tenant(self):
        """Outro tenant nao enxerga nem aprova a execucao."""
        registry, _ = build_registry()
        store = ExecutionStore()
        runner = PersistentRunner(registry, store, tenant_id="t1")
        started = runner.start(make_playbook(), make_alert())
        other = PersistentRunner(registry, store, tenant_id="t2")
        self.assertIsNone(store.get("t2", started["id"]))
        with self.assertRaises(ConnectorError):
            other.approve(make_playbook(), started["id"], "s2")

    def test_persistencia_em_arquivo(self):
        """Nova instancia sobre o mesmo arquivo le a execucao pausada."""
        registry, _ = build_registry()
        with tempfile.TemporaryDirectory() as td:
            path = str(Path(td) / "exec.sqlite")
            runner = PersistentRunner(registry, ExecutionStore(path), tenant_id="t1")
            started = runner.start(make_playbook(), make_alert())
            reopened = ExecutionStore(path).get("t1", started["id"])
            self.assertIsNotNone(reopened)
            assert reopened is not None
            self.assertEqual(reopened["status"], "paused_approval")
            self.assertEqual(reopened["context"]["alert"]["title"], "alerta")

    def test_retries(self):
        """Passo com retries repete a acao apos ConnectorError."""
        calls = {"n": 0}
        registry = ActionRegistry(dry_run=True)

        def flaky(params: dict) -> dict:
            calls["n"] += 1
            if calls["n"] == 1:
                raise ConnectorError("falha temporaria")
            return {"status": "ok"}

        registry.register("flaky", flaky)
        playbook = Playbook(id="p", title="t", trigger={},
                            steps=(Step(id="s1", action="flaky", retries=1),))
        out = PersistentRunner(registry, ExecutionStore(), "t1").start(
            playbook, make_alert())
        self.assertEqual(out["status"], "ok")
        self.assertEqual(out["trail"][0]["attempts"], 2)

    def test_erro_com_stop_interrompe(self):
        """Acao nao registrada com on_error=stop encerra em error."""
        registry = ActionRegistry(dry_run=True)
        playbook = Playbook(id="p", title="t", trigger={},
                            steps=(Step(id="s1", action="nao.existe"),))
        out = PersistentRunner(registry, ExecutionStore(), "t1").start(
            playbook, make_alert())
        self.assertEqual(out["status"], "error")
        self.assertEqual(out["trail"][0]["status"], "error")

    def test_lista_execucoes(self):
        """list devolve as execucoes do tenant."""
        registry, _ = build_registry()
        store = ExecutionStore()
        runner = PersistentRunner(registry, store, tenant_id="t1")
        runner.start(make_playbook(), make_alert())
        runner.start(make_playbook(), make_alert())
        self.assertEqual(len(store.list("t1")), 2)
        self.assertEqual(store.list("t2"), [])


if __name__ == "__main__":
    unittest.main()
