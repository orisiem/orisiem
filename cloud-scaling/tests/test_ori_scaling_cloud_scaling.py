"""Testes automatizados do ORI CLOUD SCALING (unittest + séries sintéticas)."""
from __future__ import annotations

import io
import json
import unittest
from contextlib import redirect_stdout
from dataclasses import replace
from datetime import datetime, timedelta, timezone

from ori_scaling import (PROFILE_ORDER, PROFILES, Action, AutoScaler, CostModel, Layer,
                         MetricSample, capacity_report, default_policy, get_profile,
                         monthly_cost, profile_table, run_simulation)
from ori_scaling.cli import main as cli_main
from ori_scaling.policy import LayerLimit

T0 = datetime(2026, 1, 1, tzinfo=timezone.utc)


def high_sample(profile, minutes, eps_factor=1.05):
    cap = capacity_report(profile).eps_max
    return MetricSample(timestamp=T0 + timedelta(minutes=minutes), eps=cap * eps_factor,
                        queue_depth=6000.0, ingest_latency_ms=2600.0, cpu_pct=95.0,
                        memory_pct=92.0, hot_disk_pct=55.0, source="test:high")


def busy_sample(profile, minutes, eps_factor=0.85):
    cap = capacity_report(profile).eps_max
    return MetricSample(timestamp=T0 + timedelta(minutes=minutes), eps=cap * eps_factor,
                        queue_depth=900.0, ingest_latency_ms=900.0, cpu_pct=70.0,
                        memory_pct=70.0, hot_disk_pct=52.0, source="test:busy")


def low_sample(profile, minutes, eps_factor=0.10):
    cap = capacity_report(profile).eps_max
    return MetricSample(timestamp=T0 + timedelta(minutes=minutes), eps=cap * eps_factor,
                        queue_depth=40.0, ingest_latency_ms=110.0, cpu_pct=18.0,
                        memory_pct=25.0, hot_disk_pct=28.0, source="test:low")


def mid_sample(profile, minutes, eps_factor=0.50):
    cap = capacity_report(profile).eps_max
    return MetricSample(timestamp=T0 + timedelta(minutes=minutes), eps=cap * eps_factor,
                        queue_depth=100.0, ingest_latency_ms=150.0, cpu_pct=45.0,
                        memory_pct=45.0, hot_disk_pct=35.0, source="test:mid")


def total_nodes(profile):
    return profile.ingest.count + profile.index.count + profile.search.count


def build_scaler(profile="medio", dry_run=False, **policy_kwargs):
    base = get_profile(profile)
    policy = default_policy(base, mode=policy_kwargs.pop("mode", "auto"), dry_run=dry_run)
    if policy_kwargs:
        policy = replace(policy, **policy_kwargs)
    return AutoScaler(base, policy=policy), base


class TestCatalogoEPerfis(unittest.TestCase):
    def test_cinco_perfis_com_custo_e_capacidade_crescentes(self):
        self.assertEqual(list(PROFILE_ORDER), ["lab", "pequeno", "medio", "grande", "enterprise"])
        costs = [monthly_cost(PROFILES[s]).total for s in PROFILE_ORDER]
        eps = [capacity_report(PROFILES[s]).eps_max for s in PROFILE_ORDER]
        self.assertEqual(costs, sorted(costs))
        self.assertEqual(eps, sorted(eps))
        for slug in PROFILE_ORDER:
            profile = PROFILES[slug]
            self.assertGreater(profile.ingest.count, 0)
            self.assertGreater(profile.index.count, 0)
            self.assertGreater(profile.search.count, 0)
            self.assertGreater(profile.storage.hot_gb, 0)

    def test_tabela_de_perfis_expoe_estimativas(self):
        rows = profile_table()
        self.assertEqual(len(rows), 5)
        for row in rows:
            self.assertGreater(row["capacity"]["eps"], 0)
            self.assertGreater(row["capacity"]["gb_per_day"], 0)
            self.assertGreater(row["monthly_cost"], 0)
            self.assertIn("bottleneck", row["capacity"])

    def test_perfil_desconhecido_falha_com_mensagem_clara(self):
        with self.assertRaises(KeyError):
            get_profile("gigante")

    def test_scale_to_zero_somente_no_laboratorio(self):
        lab = get_profile("lab")
        self.assertTrue(lab.scale_to_zero_allowed)
        self.assertFalse(get_profile("medio").scale_to_zero_allowed)
        com_idle = monthly_cost(lab, idle_stop_hours_per_day=8).total
        sem_idle = monthly_cost(lab, idle_stop_hours_per_day=0).total
        self.assertLess(com_idle, sem_idle)


class TestMotorAutoScaling(unittest.TestCase):
    def test_pico_de_eps_dispara_scale_up(self):
        scaler, base = build_scaler(dry_run=False)
        aplicados = 0
        for minute in range(0, 60, 5):
            decision = scaler.evaluate(high_sample(base, minute))
            if decision.action is Action.SCALE_UP and decision.applied:
                aplicados += 1
        self.assertGreaterEqual(aplicados, 1)
        self.assertGreater(total_nodes(scaler.profile), total_nodes(base))
        self.assertLessEqual(scaler.cost().total, scaler.policy.cost_cap_month)

    def test_vale_dispara_scale_down_apos_estabilizacao(self):
        scaler, base = build_scaler(dry_run=True)
        downs = []
        inicio_vale = 30
        for minute in range(0, 150, 5):
            sample = (busy_sample(base, minute) if minute < inicio_vale
                      else low_sample(base, minute))
            decision = scaler.evaluate(sample)
            if decision.action is Action.SCALE_DOWN:
                downs.append(decision)
        self.assertTrue(downs, "o vale deveria propor scale-down")
        primeiro = downs[0]
        self.assertTrue(primeiro.approval_required)
        self.assertFalse(primeiro.applied)
        espera = (primeiro.timestamp - (T0 + timedelta(minutes=inicio_vale))).total_seconds()
        self.assertGreaterEqual(espera, scaler.policy.stabilization_seconds)
        self.assertEqual(total_nodes(scaler.profile), total_nodes(base))
        self.assertTrue(any(d.action is Action.SCALE_DOWN for d in scaler.pending.values()))

    def test_teto_de_custo_bloqueia_e_exige_aprovacao_humana(self):
        scaler, base = build_scaler(dry_run=False)
        teto = round(monthly_cost(base).total * 1.0001, 2)
        scaler.policy = replace(scaler.policy, cost_cap_month=teto)
        bloqueadas = []
        for minute in range(0, 40, 5):
            decision = scaler.evaluate(high_sample(base, minute))
            if decision.action is Action.BLOCKED_COST:
                bloqueadas.append(decision)
        self.assertTrue(bloqueadas)
        primeira = bloqueadas[0]
        self.assertTrue(primeira.approval_required)
        self.assertGreater(primeira.cost_after, teto)
        self.assertEqual(total_nodes(scaler.profile), total_nodes(base))
        aprovada = scaler.approve(primeira.decision_id, approver="ana",
                                  when=primeira.timestamp + timedelta(minutes=1))
        self.assertTrue(aprovada.applied)
        self.assertEqual(total_nodes(scaler.profile),
                         total_nodes(base) + len([c for c in aprovada.changes]))
        self.assertGreater(scaler.cost().total, teto)

    def test_histerese_evita_oscilacao(self):
        scaler, base = build_scaler(dry_run=False)
        mudancas = 0
        for i in range(40):
            sample = high_sample(base, i * 5) if i % 2 == 0 else mid_sample(base, i * 5)
            decision = scaler.evaluate(sample)
            mudancas += len([c for c in decision.changes if not c.blocked])
        self.assertEqual(mudancas, 0)
        self.assertEqual(scaler.pending, {})

    def test_disco_hot_acima_do_limite_escala_armazenamento(self):
        scaler, base = build_scaler(dry_run=False)
        cap = capacity_report(base).eps_max
        for i in range(4):
            scaler.evaluate(MetricSample(timestamp=T0 + timedelta(minutes=5 * i),
                                         eps=cap * 0.2, queue_depth=10.0,
                                         ingest_latency_ms=60.0, cpu_pct=20.0,
                                         memory_pct=25.0, hot_disk_pct=88.0))
        self.assertGreater(scaler.profile.storage.hot_gb, base.storage.hot_gb)

    def test_limites_maximos_bloqueiam_escala(self):
        scaler, base = build_scaler(dry_run=False)
        limits = dict(scaler.policy.limits)
        for name in ("ingest", "index", "search"):
            lim = limits[name]
            limits[name] = LayerLimit(minimum=lim.minimum, step=lim.step,
                                      maximum=float(scaler.layer_value(Layer(name))))
        scaler.policy = replace(scaler.policy, limits=limits)
        acoes = [scaler.evaluate(high_sample(base, m)).action for m in range(0, 30, 5)]
        self.assertIn(Action.BLOCKED_LIMIT, acoes)
        self.assertEqual(total_nodes(scaler.profile), total_nodes(base))

    def test_dry_run_bloqueia_aprovacao(self):
        scaler, base = build_scaler(dry_run=True)
        for minute in range(0, 150, 5):
            sample = (busy_sample(base, minute) if minute < 30
                      else low_sample(base, minute))
            scaler.evaluate(sample)
        pendentes = [d for d in scaler.pending.values() if d.action is Action.SCALE_DOWN]
        self.assertTrue(pendentes)
        with self.assertRaises(RuntimeError):
            scaler.approve(pendentes[0].decision_id)

    def test_modo_manual_nao_age(self):
        base = get_profile("medio")
        scaler = AutoScaler(base, policy=default_policy(base, mode="manual"))
        decision = scaler.evaluate(high_sample(base, 0))
        self.assertIs(decision.action, Action.NOOP)
        self.assertFalse(decision.applied)

    def test_politica_valida_histerese_modo_e_limites(self):
        policy = default_policy(get_profile("medio"))
        with self.assertRaises(ValueError):
            replace(policy, eps_down_ratio=0.90)
        with self.assertRaises(ValueError):
            replace(policy, mode="turbo")
        with self.assertRaises(ValueError):
            replace(policy, limits={"ingest": LayerLimit(minimum=5, maximum=2)})

    def test_auditoria_registra_decisao_e_motivo(self):
        scaler, base = build_scaler(dry_run=False)
        for minute in range(0, 30, 5):
            scaler.evaluate(high_sample(base, minute))
        eventos = scaler.audit.events()
        self.assertTrue(any(e.kind == "decision" and e.action == "scale_up" for e in eventos))
        ups = [e for e in eventos if e.action == "scale_up"]
        self.assertTrue(any(e.payload["metrics"] for e in ups))
        self.assertIn("queue_depth", scaler.audit.metrics_histogram())
        self.assertGreaterEqual(scaler.audit.stats().get("scale_up", 0), 1)
        linhas = scaler.audit.to_jsonl().splitlines()
        self.assertEqual(len(linhas), len(eventos))
        self.assertIn("payload", json.loads(linhas[0]))


class TestSimuladorECli(unittest.TestCase):
    def test_simulador_pico_aplica_e_oscilante_nao(self):
        pico = run_simulation("pico", "medio", steps=40, dry_run=False)
        self.assertEqual(len(pico.timeline), 40)
        self.assertGreater(pico.counts.get("scale_up", 0), 0)
        self.assertGreater(pico.applied_changes, 0)
        self.assertLessEqual(pico.cost_end, pico.cost_cap + 1e-6)

        oscilante = run_simulation("oscilante", "medio", steps=30, dry_run=False)
        self.assertEqual(oscilante.applied_changes, 0)
        self.assertEqual(oscilante.direction_flips, 0)

    def test_simulador_e_deterministico_com_seed(self):
        a = run_simulation("pico", "medio", steps=20, dry_run=True, seed=11)
        b = run_simulation("pico", "medio", steps=20, dry_run=True, seed=11)
        self.assertEqual([r["action"] for r in a.timeline], [r["action"] for r in b.timeline])
        self.assertEqual([r["cost_after"] for r in a.timeline],
                         [r["cost_after"] for r in b.timeline])

    def test_dry_run_e_o_padrao_do_simulador(self):
        resultado = run_simulation("pico", "medio", steps=20)
        self.assertTrue(resultado.dry_run)
        self.assertEqual(resultado.applied_changes, 0)

    def test_cli_profiles_e_simulacao(self):
        buffer = io.StringIO()
        with redirect_stdout(buffer):
            codigo = cli_main(["profiles"])
        self.assertEqual(codigo, 0)
        self.assertIn("Laboratório", buffer.getvalue())

        buffer = io.StringIO()
        with redirect_stdout(buffer):
            codigo = cli_main(["simulate", "--cenario", "pico", "--perfil", "medio",
                               "--passos", "12", "--json"])
        self.assertEqual(codigo, 0)
        payload = json.loads(buffer.getvalue())
        self.assertEqual(payload["scenario"], "pico")


if __name__ == "__main__":
    unittest.main(verbosity=2)