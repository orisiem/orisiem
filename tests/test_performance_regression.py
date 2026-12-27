"""Regressão de performance: ingestão, correlação e CTI (CIDR).

Limites propositalmente generosos (CI com CPU compartilhada): o objetivo
é pegar regressão algorítmica — varredura linear de CIDRs por evento,
re-ordenação/re-varredura do buffer de correlação a cada feed
(quadrático), estado de grupos crescendo sem eviction — não medir a
máquina. Os tempos esperados pós-otimização são 10–100x menores que os
tetos; os caminhos antigos estouravam os tetos por ordens de grandeza.
Benchmark completo: ``scripts/bench_performance.py``.
"""
from __future__ import annotations

import json
import sys
import time
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from siem_soar.correlation import Correlator  # noqa: E402
from siem_soar.cti import IndicatorStore  # noqa: E402
from siem_soar.ingest import parse_any, parse_timestamp_any  # noqa: E402
from siem_soar.models import Event  # noqa: E402
from siem_soar.rules import Rule  # noqa: E402

BASE = datetime(2026, 12, 25, tzinfo=timezone.utc)


def ev(seconds: float, **fields) -> Event:
    return Event(fields=fields, timestamp=BASE + timedelta(seconds=seconds))


def corr_rule(**corr) -> Rule:
    return Rule.from_dict({"id": "c1", "title": "C", "level": "high",
                           "correlation": corr})


def cti_store(n_cidr: int) -> IndicatorStore:
    store = IndicatorStore(min_confidence=50)
    for i in range(n_cidr):
        store.add_record(
            {"type": "ipv4-cidr", "value": f"10.{(i >> 8) % 256}.{i % 256}.0/24",
             "confidence": 90, "source": "teste"}, now=BASE)
    return store


class TestCtiCidrIndex(unittest.TestCase):
    """Índice de prefixos: correção (precedência/allowlist/remove/purge)."""

    def test_precedencia_primeiro_inserido_utilizavel(self):
        store = IndicatorStore(min_confidence=50)
        store.add_record({"type": "ipv4-cidr", "value": "198.51.100.0/24",
                          "confidence": 90}, now=BASE)
        store.add_record({"type": "ipv4-cidr", "value": "198.51.0.0/16",
                          "confidence": 90}, now=BASE)
        m = store.match_event({"source.ip": "198.51.100.7"}, at=BASE)
        self.assertEqual([x.indicator.value for x in m], ["198.51.100.0/24"])
        # revogado o primeiro, o próximo que contém o IP assume
        store.revoke("ipv4-cidr", "198.51.100.0/24")
        m = store.match_event({"source.ip": "198.51.100.7"}, at=BASE)
        self.assertEqual([x.indicator.value for x in m], ["198.51.0.0/16"])

    def test_remove_e_purge_saem_do_indice(self):
        store = cti_store(10)
        self.assertTrue(store.match_event({"source.ip": "10.0.3.9"}, at=BASE))
        self.assertTrue(store.remove("ipv4-cidr", "10.0.3.0/24"))
        self.assertEqual(store.match_event({"source.ip": "10.0.3.9"}, at=BASE),
                         [])
        self.assertEqual(store.purge_expired(BASE + timedelta(days=365)), 9)
        self.assertEqual(store.match_event({"source.ip": "10.0.4.9"},
                                           at=BASE), [])

    def test_allowlist_cidr_e_ipv6(self):
        store = IndicatorStore(min_confidence=50)
        store.add_record({"type": "ipv4-cidr", "value": "203.0.113.0/24",
                          "confidence": 90}, now=BASE)
        store.add_record({"type": "ipv6-cidr", "value": "2001:db8:1::/48",
                          "confidence": 90}, now=BASE)
        store.add_allowlist("ipv4-cidr", "203.0.113.128/25")
        self.assertEqual(
            store.match_event({"source.ip": "203.0.113.200"}, at=BASE), [])
        self.assertTrue(
            store.match_event({"source.ip": "203.0.113.10"}, at=BASE))
        m = store.match_event({"source.ip": "2001:db8:1::5"}, at=BASE)
        self.assertEqual([x.match_kind for x in m], ["cidr"])

    def test_match_miss_com_muitos_cidrs_nao_varre(self):
        store = cti_store(5_000)
        miss = {"source.ip": "192.0.2.123", "destination.ip": "192.0.2.124"}
        start = time.perf_counter()
        for _ in range(200):
            self.assertEqual(store.match_event(miss, at=BASE), [])
        # índice: ~ms; varredura antiga: 200 x 2 campos x 5k redes
        # re-parseadas = dezenas de segundos
        self.assertLess(time.perf_counter() - start, 2.0)


class TestCorrelationIncremental(unittest.TestCase):
    """Estado incremental: limiares, atrasados, dedupe, cooldown, eviction."""

    def test_value_count_expira_distintos_da_janela(self):
        co = Correlator([corr_rule(
            type="value_count", rules=["r1"], field="destination.port",
            group_by=["source.ip"], timespan="5m", threshold={"gte": 3})])
        ip = {"source.ip": "203.0.113.9"}
        co.feed("r1", ev(0, **ip, **{"destination.port": 22}))
        co.feed("r1", ev(10, **ip, **{"destination.port": 80}))
        # 22 e 80 saem da janela; só 443/8080 contam -> sem alerta
        self.assertEqual(co.feed("r1", ev(400, **ip,
                                          **{"destination.port": 443})), [])
        self.assertEqual(co.feed("r1", ev(410, **ip,
                                          **{"destination.port": 8080})), [])
        alerts = co.feed("r1", ev(420, **ip, **{"destination.port": 53}))
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0].context["distinct_values"],
                         ["443", "53", "8080"])

    def test_temporal_ordered_com_repeticao_e_atrasado(self):
        co = Correlator([corr_rule(
            type="temporal_ordered", rules=["a", "b", "a"],
            group_by=["user.name"], timespan="5m")])
        user = {"user.name": "alice"}
        self.assertEqual(co.feed("a", ev(0, **user)), [])
        self.assertEqual(co.feed("a", ev(10, **user)), [])
        # b atrasado (ts entre os dois a) completa a sequência na
        # janela ancorada no hit mais recente
        alerts = co.feed("b", ev(5, **user))
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0].context["count"], 3)

    def test_dedupe_cooldown_e_evento_muito_atrasado(self):
        co = Correlator([corr_rule(
            type="event_count", rules=["r1"], group_by=["user.name"],
            timespan="5m", threshold={"gte": 2})])
        user = {"user.name": "alice"}
        first = ev(600, **user)
        self.assertEqual(co.feed("r1", first), [])
        self.assertEqual(co.feed("r1", first), [])  # reentrega: não conta
        # 10 min antes: fora da janela do hit futuro, sem alerta
        self.assertEqual(co.feed("r1", ev(0, **user)), [])
        alerts = co.feed("r1", ev(610, **user))
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0].context["count"], 2)
        # cooldown: hits na janela seguinte não disparam de novo
        self.assertEqual(co.feed("r1", ev(620, **user)), [])
        self.assertEqual(co.feed("r1", ev(630, **user)), [])

    def test_eviction_de_grupos_e_cooldowns(self):
        co = Correlator([corr_rule(
            type="event_count", rules=["r1"], group_by=["user.name"],
            timespan="5m", threshold={"gte": 2})])
        for i in range(3_000):
            co.feed("r1", ev(i * 0.01, **{"user.name": f"user{i}"}))
        self.assertGreaterEqual(len(co._buffers), 3_000)
        # relógio avança 1h (>2 janelas): grupos velhos são evictados
        later = 3_000 * 0.01 + 3600
        for i in range(1_500):
            co.feed("r1", ev(later + i * 0.01,
                             **{"user.name": f"novo{i % 50}"}))
        self.assertLess(len(co._buffers), 200)
        self.assertLess(len(co._cooldown_until), 200)

    def test_feed_mesmo_grupo_nao_e_quadratico(self):
        # janela grande que nunca dispara: buffer cresce até o teto;
        # re-varrer/re-ordenar a cada feed era O(n^2 log n)
        for rule, gen in (
            (corr_rule(type="value_count", rules=["r1"],
                       field="destination.port", group_by=["source.ip"],
                       timespan="1h", threshold={"gte": 10 ** 9}),
             lambda i: ("r1", ev(i * 0.1, **{"source.ip": "203.0.113.9",
                                              "destination.port": i % 100}))),
            (corr_rule(type="temporal_ordered", rules=["a", "b", "c"],
                       group_by=["user.name"], timespan="1h"),
             lambda i: ("a" if i % 2 == 0 else "b",
                        ev(i * 0.1, **{"user.name": "alice"}))),
            (corr_rule(type="event_count", rules=["r1"],
                       group_by=["user.name"], timespan="1h",
                       threshold={"gte": 10 ** 9}),
             lambda i: ("r1", ev(i * 0.1, **{"user.name": "alice"}))),
        ):
            co = Correlator([rule])
            items = [gen(i) for i in range(4_000)]
            start = time.perf_counter()
            for rule_id, event in items:
                self.assertEqual(co.feed(rule_id, event), [])
            self.assertLess(time.perf_counter() - start, 2.0,
                            rule.correlation["type"])


class TestIngestPerformance(unittest.TestCase):
    """Ingestão mista: correção dos caminhos rápidos + teto generoso."""

    def test_timestamps_syslog_apache_e_unicode(self):
        ts, assumed = parse_timestamp_any("Dec 25 21:01:01",
                                          reference_year=2026)
        self.assertEqual((ts.hour, ts.minute, ts.year), (21, 1, 2026))
        self.assertTrue(assumed)
        ts, _ = parse_timestamp_any("25/Dec/2026:21:01:01")
        self.assertEqual((ts.day, ts.month, ts.year), (25, 12, 2026))
        result = parse_any(json.dumps(
            {"@timestamp": "2026-12-25T21:00:00Z",
             "message": "usuário José falhou no logon",
             "user.name": "josé", "source.ip": "203.0.113.9"}))
        self.assertTrue(result.ok)
        self.assertIn("José", result.event.fields["message"])

    def test_parse_misto_teto_generoso(self):
        records = []
        for i in range(1_000):
            ts = (BASE + timedelta(seconds=i)).isoformat().replace(
                "+00:00", "Z")
            ip = f"203.0.113.{i % 250 + 1}"
            kind = i % 4
            if kind == 0:
                records.append(json.dumps({
                    "@timestamp": ts, "event.action": "logon",
                    "event.outcome": "failure", "user.name": f"user{i % 500}",
                    "source.ip": ip, "host.name": f"srv-{i % 40}",
                    "message": "Failed password for user from remote host"}))
            elif kind == 1:
                records.append(
                    f"Dec 25 21:{i % 60:02d}:{i % 60:02d} srv-{i % 40} "
                    f"sshd[{1000 + i % 5000}]: Failed password for "
                    f"user{i % 500} from {ip} port 22 ssh2")
            elif kind == 2:
                records.append(
                    "CEF:0|ExampleVendor|ExampleFW|1.0|100|Connection "
                    f"denied|7|src={ip} dst=192.0.2.10 spt=40000 dpt=443 "
                    f"proto=TCP act=deny suser=user{i % 500} "
                    f"shost=srv-{i % 40} rt={1766700000000 + i * 1000} "
                    "msg=connection denied")
            else:
                records.append(
                    f"timestamp={ts} action=deny src_ip={ip} "
                    f"user=user{i % 500} host=srv-{i % 40} "
                    "msg=connection denied by policy")
        start = time.perf_counter()
        ok = sum(parse_any(record).ok for record in records)
        elapsed = time.perf_counter() - start
        self.assertEqual(ok, 1_000)
        self.assertLess(elapsed, 8.0)  # esperado: bem abaixo de 1s


if __name__ == "__main__":
    unittest.main()
