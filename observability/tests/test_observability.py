"""Testes do módulo de observabilidade do ORI SIEM (somente dados sintéticos)."""
from __future__ import annotations

import json
import unittest
import urllib.request

from ori_observability import (
    AlertRule, HealthStatus, InMemorySink, MttrTracker, ObservabilityAlertEngine,
    ObservabilityConfig, ObservabilityHub, ObservabilityServer, ObservabilityState,
    OriAlertBridge, SloEngine, SloSpec, TraceStore, default_rules, otlp, prometheus,
)
from ori_observability.models import Span, TraceContext, new_span_id


def _sample_state(now):
    return ObservabilityState(
        sources={"wazuh": {"eps": 0.0, "total": 0, "last_event_at": None, "declared_at": now - 600}},
        queues={"ingest": {"queue": "ingest", "depth": 9000, "capacity": 10000, "growth_per_min": 150.0}},
        drops={"syslog": {"ratio": 0.05, "dropped": 500, "by_reason": {"parse_error": 500}}},
        stage_error_rate={"normalize": 0.2},
        resources={"disk_percent": 95.0},
        slos=[{"name": "ori_availability", "status": "breach", "budget_consumed_ratio": 2.0,
               "achieved": 0.98, "target": 0.995}],
    )


class RegistryTests(unittest.TestCase):
    def test_counter_gauge_histograma(self):
        hub = ObservabilityHub()
        registry = hub.registry
        registry.inc("ori_test_total", 2, {"source": "s1"})
        registry.inc("ori_test_total", 3, {"source": "s1"})
        registry.gauge("ori_test_gauge", 42.5)
        for value in (5, 50, 500, 12000):
            registry.observe("ori_test_latency_ms", value, {"stage": "ingest"})
        self.assertEqual(registry.value("ori_test_total", {"source": "s1"}), 5.0)
        self.assertEqual(registry.value("ori_test_gauge"), 42.5)
        stats = registry.histogram_values("ori_test_latency_ms")[0][1]
        self.assertEqual(stats["count"], 4)
        self.assertIsNotNone(stats["p95"])
        self.assertEqual(len(stats["bounds"]), len(stats["counts"]))

    def test_limite_de_cardinalidade(self):
        hub = ObservabilityHub(ObservabilityConfig(metrics_max_series_per_metric=2))
        for index in range(5):
            hub.registry.inc("ori_card_total", 1, {"k": str(index)})
        self.assertEqual(hub.registry.series_count(), 2)
        families = {f["name"]: f for f in hub.registry.families_snapshot()}
        dropped = families["ori_metrics_series_dropped_total"]["series"][0]["value"]
        self.assertEqual(dropped, 3.0)


class PipelineTests(unittest.TestCase):
    def test_trace_ponta_a_ponta(self):
        hub = ObservabilityHub()
        hub.declare_source("wazuh")
        event = hub.start_event("wazuh", event_id="evt-0001")
        with hub.stage(event, "collect"):
            pass
        with hub.stage(event, "ingest"):
            pass
        with hub.stage(event, "normalize"):
            pass
        with hub.stage(event, "correlate"):
            pass
        hub.finish_event(event, "ok")
        trace = hub.trace_store.get(event.trace_id)
        self.assertIsNotNone(trace)
        self.assertEqual(trace["status"], "ok")
        self.assertEqual(trace["span_count"], 5)
        stages = [s["stage"] for s in trace["stages"]]
        self.assertEqual(stages, ["collect", "ingest", "normalize", "correlate", "event"])
        self.assertEqual(hub.registry.value("ori_events_ingested_total", {"source": "wazuh"}), 1.0)
        self.assertGreater(hub.eps.rate("wazuh"), 0.0)

    def test_erro_em_etapa(self):
        hub = ObservabilityHub()
        event = hub.start_event("syslog", event_id="evt-0002")
        with self.assertRaises(ValueError):
            with hub.stage(event, "normalize"):
                raise ValueError("payload sintético inválido")
        hub.finish_event(event, "error")
        trace = hub.trace_store.get(event.trace_id)
        self.assertEqual(trace["status"], "error")
        erro = hub.registry.value("ori_pipeline_stage_errors_total", {"stage": "normalize", "source": "syslog"})
        self.assertEqual(erro, 1.0)

    def test_eps_janela_deslizante(self):
        hub = ObservabilityHub()
        clock = [1000.0]
        hub.eps._clock = lambda: clock[0]
        hub.eps.mark("wazuh", 10)
        self.assertAlmostEqual(hub.eps.rate("wazuh"), 10 / 60.0, places=3)
        clock[0] = 1061.0
        self.assertEqual(hub.eps.rate("wazuh"), 0.0)

    def test_fila_crescendo(self):
        hub = ObservabilityHub()
        hub.queues._clock = lambda: 1000.0
        hub.record_queue("ingest", 100, capacity=1000)
        hub.queues._clock = lambda: 1120.0
        hub.record_queue("ingest", 400, capacity=1000)
        growth = hub.queues.growth_per_minute("ingest", now=1120.0)
        self.assertAlmostEqual(growth, 150.0, places=1)

    def test_quarentena_e_descarte(self):
        hub = ObservabilityHub()
        hub.record_drop("syslog", "fila_cheia", 3)
        hub.record_quarantine("syslog", "schema_invalido", 2)
        self.assertEqual(hub.registry.value("ori_events_dropped_total",
                                            {"source": "syslog", "reason": "fila_cheia"}), 3.0)
        self.assertEqual(hub.registry.value("ori_events_quarantined_total",
                                            {"source": "syslog", "reason": "schema_invalido"}), 2.0)


class SloTests(unittest.TestCase):
    def test_availability_breach_e_no_data(self):
        hub = ObservabilityHub()
        engine = SloEngine(hub.registry, specs=[SloSpec("avail", "teste", "availability", 0.995)])
        self.assertEqual(engine.evaluate()[0].status, "no_data")
        hub.registry.inc("ori_platform_health_checks_total", 990, {"result": "up"})
        hub.registry.inc("ori_platform_health_checks_total", 10, {"result": "down"})
        result = engine.evaluate()[0]
        self.assertEqual(result.status, "breach")
        self.assertAlmostEqual(result.achieved, 0.99, places=4)
        self.assertGreater(result.budget_consumed_ratio, 1.0)

    def test_latencia_dentro_da_meta(self):
        hub = ObservabilityHub()
        engine = SloEngine(hub.registry, specs=[
            SloSpec("lat", "teste", "latency_within", 0.95, threshold=5000.0, params={"stage": "ingest"})])
        for _ in range(9):
            hub.registry.observe("ori_pipeline_stage_duration_ms", 100.0, {"stage": "ingest", "source": "wazuh"})
        hub.registry.observe("ori_pipeline_stage_duration_ms", 20000.0, {"stage": "ingest", "source": "wazuh"})
        result = engine.evaluate()[0]
        self.assertAlmostEqual(result.achieved, 0.9, places=3)
        self.assertEqual(result.status, "breach")

    def test_mttr(self):
        tracker = MttrTracker()
        tracker.open_alert("a1", opened_at=100.0)
        tracker.resolve_alert("a1", resolved_at=400.0)
        tracker.open_alert("a2", opened_at=100.0)
        tracker.resolve_alert("a2", resolved_at=1300.0)
        self.assertAlmostEqual(tracker.mean_seconds(now=2000.0), 750.0, places=1)
        good, total = tracker.within_ratio(1800.0, 604800, 2000.0)
        self.assertEqual((good, total), (2.0, 2.0))


class AlertTests(unittest.TestCase):
    def test_regras_padrao_disparam(self):
        sink = InMemorySink()
        engine = ObservabilityAlertEngine(rules=default_rules(ObservabilityConfig()), sinks=[sink])
        now = 10_000.0
        events = engine.evaluate(_sample_state(now), now)
        kinds = {e.kind for e in events}
        self.assertEqual(kinds, {"source_stalled", "queue_growing", "discard_rate",
                                 "stage_error_rate", "resource_threshold", "slo_breach"})
        self.assertEqual(len(engine.active_alerts()), 6)

    def test_dedupe_e_resolucao(self):
        sink = InMemorySink()
        engine = ObservabilityAlertEngine(sinks=[sink])
        now = 10_000.0
        engine.evaluate(_sample_state(now), now)
        first_count = len(sink.events)
        engine.evaluate(_sample_state(now + 10), now + 10)  # dedupe: nada novo
        self.assertEqual(len(sink.events), first_count)
        resolved_state = _sample_state(now + 20)
        resolved_state.drops = {}
        events = engine.evaluate(resolved_state, now + 20)
        self.assertTrue(any(e.kind == "discard_rate" and e.status == "resolved" for e in events))

    def test_cooldown(self):
        rule = AlertRule(rule_id="T-1", kind="discard_rate", name="teste", threshold=0.02,
                         cooldown_seconds=600)
        engine = ObservabilityAlertEngine(rules=[rule])
        state = _sample_state(1000.0)
        self.assertEqual(len(engine.evaluate(state, 1000.0)), 1)
        clean = ObservabilityState()
        engine.evaluate(clean, 1001.0)  # resolve
        self.assertEqual(len(engine.evaluate(state, 1002.0)), 0)  # cooldown ativo
        self.assertEqual(len(engine.evaluate(state, 1700.0)), 1)  # cooldown expirado

    def test_bridge_publica_no_ori(self):
        published = []
        bridge = OriAlertBridge(published.append)
        engine = ObservabilityAlertEngine(sinks=[bridge])
        engine.evaluate(_sample_state(1000.0), 1000.0)
        self.assertTrue(published)
        payload = published[0]
        self.assertEqual(payload["source"], "ori-observability")
        for key in ("alert_id", "title", "severity", "dedupe_key", "evidence"):
            self.assertIn(key, payload)


class HealthTests(unittest.TestCase):
    def test_snapshot_com_sonda_e_conector(self):
        hub = ObservabilityHub()
        hub.register_service_probe("ingest-api", lambda: (HealthStatus.UP, "ok"))
        hub.set_connector_status("wazuh", HealthStatus.DEGRADED, "latência alta")
        snapshot = hub.check_health()
        self.assertEqual(snapshot["status"], "degraded")
        names = [c["name"] for c in snapshot["components"]]
        self.assertIn("ingest-api", names)
        self.assertIn("connector:wazuh", names)
        self.assertGreaterEqual(hub.registry.value("ori_platform_health_checks_total", {"result": "degraded"}), 1.0)

    def test_sonda_com_excecao_nao_quebra(self):
        hub = ObservabilityHub()
        def broken():
            raise RuntimeError("sonda sintética")
        hub.register_service_probe("broken", broken)
        snapshot = hub.check_health()
        broken_component = [c for c in snapshot["components"] if c["name"] == "broken"][0]
        self.assertEqual(broken_component["status"], HealthStatus.UNKNOWN)


class ExportTests(unittest.TestCase):
    def test_prometheus_formato(self):
        hub = ObservabilityHub()
        hub.registry.inc("ori_test_total", 1, {"source": 'a"b'})
        hub.registry.observe("ori_pipeline_stage_duration_ms", 25.0, {"stage": "ingest", "source": "wazuh"})
        text = hub.prometheus_text()
        self.assertIn("# TYPE ori_test_total counter", text)
        self.assertIn('ori_test_total{source="a\\"b"} 1', text)
        self.assertIn('ori_pipeline_stage_duration_ms_bucket{le="+Inf"', text)
        self.assertIn("_sum{", text)
        self.assertTrue(text.endswith("\n"))

    def test_otlp_metrics_e_traces(self):
        hub = ObservabilityHub()
        hub.registry.inc("ori_test_total", 1, {"source": "wazuh"})
        hub.registry.observe("ori_pipeline_stage_duration_ms", 25.0, {"stage": "ingest", "source": "wazuh"})
        payload = hub.otlp_metrics()
        metrics = payload["resourceMetrics"][0]["scopeMetrics"][0]["metrics"]
        names = {m["name"] for m in metrics}
        self.assertIn("ori_test_total", names)
        histogram = [m for m in metrics if m["name"] == "ori_pipeline_stage_duration_ms"][0]
        data = histogram["histogram"]["dataPoints"][0]
        self.assertEqual(data["count"], "1")
        self.assertEqual(len(data["bucketCounts"]), len(data["explicitBounds"]) + 1)
        hub.start_event("wazuh", event_id="e1")
        event = hub.start_event("wazuh", event_id="e2")
        with hub.stage(event, "ingest"):
            pass
        hub.finish_event(event, "ok")
        traces = hub.otlp_traces()
        spans = traces["resourceSpans"][0]["scopeSpans"][0]["spans"]
        self.assertTrue(spans)
        self.assertEqual(len(spans[0]["traceId"]), 32)

    def test_exportador_desabilitado_nao_faz_rede(self):
        exporter = otlp.OtlpHttpExporter(endpoint="http://127.0.0.1:9", enabled=False)
        result = exporter.export_metrics(ObservabilityHub().registry)
        self.assertEqual(result["status"], "disabled")


class EndpointTests(unittest.TestCase):
    def test_rotas_http(self):
        hub = ObservabilityHub()
        hub.declare_source("wazuh")
        event = hub.start_event("wazuh", event_id="e1")
        with hub.stage(event, "ingest"):
            pass
        hub.finish_event(event, "ok")
        server = ObservabilityServer(hub, host="127.0.0.1", port=0).start()
        try:
            base = f"http://{server.host}:{server.port}"
            with urllib.request.urlopen(base + "/healthz", timeout=5) as response:
                self.assertEqual(response.status, 200)
                self.assertIn("components", json.loads(response.read().decode("utf-8")))
            with urllib.request.urlopen(base + "/metrics", timeout=5) as response:
                self.assertIn("# TYPE", response.read().decode("utf-8"))
            with urllib.request.urlopen(base + "/api/observability/summary", timeout=5) as response:
                summary = json.loads(response.read().decode("utf-8"))
            for key in ("health", "pipeline", "slos", "alerts", "traces"):
                self.assertIn(key, summary)
            with urllib.request.urlopen(base + "/api/observability/traces/" + event.trace_id, timeout=5) as response:
                trace = json.loads(response.read().decode("utf-8"))
            self.assertEqual(trace["trace_id"], event.trace_id)
        finally:
            server.stop()

    def test_contrato_do_console(self):
        hub = ObservabilityHub()
        hub.declare_source("wazuh")
        event = hub.start_event("wazuh", event_id="e1")
        with hub.stage(event, "ingest"):
            pass
        hub.finish_event(event, "ok")
        summary = hub.evaluate()
        self.assertEqual(summary["service"], "ori-siem")
        for key in ("generated_at", "status", "uptime_seconds", "health", "pipeline",
                    "slos", "slo_summary", "alerts", "traces", "metrics"):
            self.assertIn(key, summary)
        self.assertIn("sources", summary["pipeline"])
        self.assertIn("stage_latency_ms", summary["pipeline"])
        self.assertIn("stage_error_rate", summary["pipeline"])


class TraceStoreTests(unittest.TestCase):
    def test_retencao_por_tempo(self):
        store = TraceStore(max_items=10, retention_seconds=10, clock=lambda: 1000.0)
        store.record(Span(trace_id="t1", span_id=new_span_id(), name="ingest", stage="ingest",
                          started_at=100.0, duration_ms=1.0, source="wazuh"))
        self.assertEqual(store.count(), 1)
        self.assertEqual(store.purge(now=2000.0), 1)
        self.assertEqual(store.count(), 0)

    def test_contexto_filho(self):
        root = TraceContext.root()
        child = root.child()
        self.assertEqual(child.trace_id, root.trace_id)
        self.assertEqual(child.parent_span_id, root.span_id)
        self.assertNotEqual(child.span_id, root.span_id)


if __name__ == "__main__":
    unittest.main()