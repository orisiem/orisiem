#!/usr/bin/env python3
"""Benchmark sintético de performance: ingestão, correlação e CTI (CIDR).

Sem rede e sem dados reais (IPs RFC 5737 / redes sintéticas, domínios
``.invalid``). Mede EPS (eventos/ops por segundo), latência média e
p50/p95/p99 por chamada e memória (delta de RSS máximo) dos caminhos quentes:

- ingestão/normalização mista (``parse_any``: JSON, syslog, CEF, KV);
- CTI ``match_event`` com muitos IOCs CIDR (miss = pior caso de scan,
  hit no último CIDR inserido) e muitos IOCs não-CIDR;
- correlação com janela grande que nunca dispara (pior caso quadrático
  se cada feed re-varrer o buffer): event_count, value_count e
  temporal_ordered, sempre no mesmo grupo;
- eviction de estado: muitos grupos distintos e avanço do relógio para
  além da janela (buffers/cooldowns não podem crescer para sempre).

Uso:
    python3 scripts/bench_performance.py              # completo
    python3 scripts/bench_performance.py --quick      # reduzido
    python3 scripts/bench_performance.py --json out.json

CPU compartilhada => valores absolutos variam; compare antes/depois na
mesma máquina e olhe as razões de escala.
"""
from __future__ import annotations

import argparse
import gc
import json
import statistics
import sys
import time
import resource
from datetime import datetime, timedelta, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from siem_soar.correlation import Correlator  # noqa: E402
from siem_soar.cti import IndicatorStore  # noqa: E402
from siem_soar.ingest import parse_any  # noqa: E402
from siem_soar.models import Event  # noqa: E402
from siem_soar.rules import Rule  # noqa: E402

BASE = datetime(2026, 12, 25, tzinfo=timezone.utc)
RESULTS: list[dict] = []


def _pct(sorted_ns: list[int], q: float) -> float:
    if not sorted_ns:
        return 0.0
    return sorted_ns[min(len(sorted_ns) - 1, int(q * len(sorted_ns)))] / 1000.0


def record(section: str, scenario: str, ops: int, seconds: float,
           lat_ns: list[int] | None = None, peak_kib: float = 0.0,
           extra: str = "") -> dict:
    row = {"section": section, "scenario": scenario, "ops": ops,
           "seconds": round(seconds, 4),
           "eps": round(ops / seconds) if seconds else None,
           "us_per_op": round(seconds / ops * 1e6, 2) if ops else None,
           "peak_kib": round(peak_kib), "extra": extra}
    if lat_ns:
        s = sorted(lat_ns)
        row.update({"p50_us": round(_pct(s, 0.50), 2),
                    "p95_us": round(_pct(s, 0.95), 2),
                    "p99_us": round(_pct(s, 0.99), 2)})
    RESULTS.append(row)
    print(f"{section:12} {scenario:52} {row['eps']:>10,} eps  "
          f"{row['us_per_op']:>9} us/op  p95={row.get('p95_us', '-')}us  "
          f"peak={row['peak_kib']:,}KiB  {extra}")
    return row


def timed_lat(section: str, scenario: str, items, fn, extra_fn=None) -> dict:
    """Latência por chamada + memória do trecho (estado pré-construído)."""
    gc.collect()
    rss0 = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    lat, t0 = [], time.perf_counter()
    for item in items:
        a = time.perf_counter_ns()
        fn(item)
        lat.append(time.perf_counter_ns() - a)
    seconds = time.perf_counter() - t0
    peak = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss - rss0
    return record(section, scenario, len(items), seconds, lat_ns=lat,
                  peak_kib=max(peak, 0),
                  extra=extra_fn() if extra_fn else "")


# ------------------------------------------------------------------ ingest
def bench_ingest(n: int) -> None:
    records = []
    for i in range(n):
        ts = (BASE + timedelta(seconds=i)).isoformat().replace("+00:00", "Z")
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
                f"CEF:0|ExampleVendor|ExampleFW|1.0|100|Connection denied|7|"
                f"src={ip} dst=192.0.2.10 spt=40000 dpt=443 proto=TCP "
                f"act=deny suser=user{i % 500} shost=srv-{i % 40} "
                f"rt={1766700000000 + i * 1000} msg=connection denied")
        else:
            records.append(
                f"timestamp={ts} action=deny src_ip={ip} user=user{i % 500} "
                f"host=srv-{i % 40} msg=connection denied by policy")
    ok = [0]

    def run(rec: str) -> None:
        ok[0] += parse_any(rec).ok

    timed_lat("ingest", f"parse_any misto JSON/syslog/CEF/KV n={n}",
              records, run, extra_fn=lambda: f"ok={ok[0]}/{n}")


# --------------------------------------------------------------------- CTI
def _cti_store(n_cidr: int, n_other: int = 0) -> IndicatorStore:
    store = IndicatorStore(min_confidence=50)
    for i in range(n_cidr):  # /24 sintéticos distintos
        store.add_record(
            {"type": "ipv4-cidr",
             "value": f"10.{(i >> 8) % 256}.{i % 256}.0/24",
             "confidence": 90, "source": "bench"},
            now=BASE)
    for i in range(n_other):
        store.add_record(
            {"type": "domain", "value": f"evil{i}.example.invalid",
             "confidence": 90, "source": "bench"}, now=BASE)
    return store


def bench_cti(quick: bool) -> None:
    for n_cidr, n_events in ((1_000, 200 if quick else 500), (10_000, 30 if quick else 60)):
        store = _cti_store(n_cidr)
        miss = {"source.ip": "192.0.2.123", "destination.ip": "192.0.2.124",
                "message": "connection attempt"}
        hits = [0]
        timed_lat("cti", f"match_event miss, {n_cidr:,} CIDRs",
                  [miss] * n_events,
                  lambda e: hits.__setitem__(
                      0, hits[0] + len(store.match_event(e, at=BASE))),
                  extra_fn=lambda: f"matches={hits[0]}")
        # hit no último CIDR inserido (pior caso de scan linear)
        last = f"10.{((n_cidr - 1) >> 8) % 256}.{(n_cidr - 1) % 256}.77"
        hit_ev = {"source.ip": last}
        hits[0] = 0
        timed_lat("cti", f"match_event hit último CIDR, {n_cidr:,} CIDRs",
                  [hit_ev] * n_events,
                  lambda e: hits.__setitem__(
                      0, hits[0] + len(store.match_event(e, at=BASE))),
                  extra_fn=lambda: f"matches={hits[0]}")
    store = _cti_store(1_000, n_other=20_000)
    miss = {"source.ip": "192.0.2.123", "dns.question.name": "ok.example.invalid"}
    timed_lat("cti", "match_event miss, 1k CIDRs + 20k domínios",
              [miss] * (100 if not quick else 50),
              lambda e: store.match_event(e, at=BASE))


# -------------------------------------------------------------- correlação
def _corr_rule(**corr) -> Rule:
    return Rule.from_dict({"id": "c1", "title": "C", "level": "high",
                           "correlation": corr})


def _ev(seconds: float, **fields) -> Event:
    return Event(fields=fields, timestamp=BASE + timedelta(seconds=seconds))


def bench_correlation(n: int) -> None:
    # Janela de 1h, limiar inalcançável: buffer cresce até n no mesmo
    # grupo. Se cada feed re-varrer o buffer, o custo total é O(n^2).
    scenarios = [
        ("event_count limiar alto, mesmo grupo",
         _corr_rule(type="event_count", rules=["r1"], group_by=["user.name"],
                    timespan="1h", threshold={"gte": 10 ** 9}),
         lambda i: ("r1", _ev(i * 0.1, **{"user.name": "alice"}))),
        ("value_count 100 distintos, mesmo grupo",
         _corr_rule(type="value_count", rules=["r1"],
                    field="destination.port", group_by=["source.ip"],
                    timespan="1h", threshold={"gte": 10 ** 9}),
         lambda i: ("r1", _ev(i * 0.1, **{"source.ip": "203.0.113.9",
                                           "destination.port": i % 100}))),
        ("temporal_ordered sem completar, mesmo grupo",
         _corr_rule(type="temporal_ordered", rules=["a", "b", "c"],
                    group_by=["user.name"], timespan="1h"),
         lambda i: ("a" if i % 2 == 0 else "b",
                    _ev(i * 0.1, **{"user.name": "alice"}))),
    ]
    for name, rule, gen in scenarios:
        co = Correlator([rule])
        items = [gen(i) for i in range(n)]
        alerts = [0]
        timed_lat("correlation", f"{name} n={n:,}", items,
                  lambda it: alerts.__setitem__(
                      0, alerts[0] + len(co.feed(*it))),
                  extra_fn=lambda: f"alerts={alerts[0]} "
                                   f"buffers={len(co._buffers)}")


def bench_eviction(n_groups: int) -> None:
    rule = _corr_rule(type="event_count", rules=["r1"],
                      group_by=["user.name"], timespan="5m",
                      threshold={"gte": 2})
    co = Correlator([rule])
    gc.collect()
    rss0 = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    t0 = time.perf_counter()
    for i in range(n_groups):  # 1 hit por grupo: nenhum alerta
        co.feed("r1", _ev(i * 0.01, **{"user.name": f"user{i}"}))
    mid_buffers, mid_cooldowns = len(co._buffers), len(co._cooldown_until)
    # relógio avança 1h além da janela; feeds novos devem evictar o velho
    later = n_groups * 0.01 + 3600
    for i in range(2_000):
        co.feed("r1", _ev(later + i * 0.01, **{"user.name": f"novo{i % 50}"}))
    seconds = time.perf_counter() - t0
    peak = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss - rss0
    record("correlation", f"eviction {n_groups:,} grupos + avanço 1h",
           n_groups + 2_000, seconds, peak_kib=max(peak, 0),
           extra=f"buffers {mid_buffers:,}->{len(co._buffers):,} "
                 f"cooldowns {mid_cooldowns:,}->{len(co._cooldown_until):,}")


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--quick", action="store_true")
    ap.add_argument("--json", metavar="PATH")
    args = ap.parse_args()
    bench_ingest(1_000 if args.quick else 4_000)
    bench_cti(args.quick)
    bench_correlation(2_000 if args.quick else 4_000)
    bench_eviction(5_000 if args.quick else 20_000)
    if args.json:
        Path(args.json).write_text(json.dumps(RESULTS, indent=2),
                                   encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
