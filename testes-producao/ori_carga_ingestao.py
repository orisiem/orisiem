#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# ori_carga_ingestao.py
"""
ORI Teste de Carga e Ingestão — gerador de carga LOCAL e 100% sintético.

Gera eventos fictícios em 7 formatos (JSON, syslog, CEF, LEEF, CSV,
Windows EVTX-like JSON e nuvem JSON), mede EPS sustentado, latência de
normalização, taxa de quarentena e estima CPU/RAM.

REGRAS DE SEGURANÇA (não configuráveis):
  * Nenhum dado sai da máquina: destino padrão = arquivo local.
  * Sinks de rede (--syslog-udp / --http-sink) aceitam SOMENTE loopback.
  * Todos os IPs ficam em 10.99.0.0/16, hosts em host-lab-NN,
    usuários em usuario.testeNN e domínios em *.exemplo-teste.local.
  * Nenhuma chamada a nuvem, nenhum recurso externo, nenhum custo.

Uso rápido:
    python3 ori_carga_ingestao.py --events 2000 --outdir ./ori_carga_out
    python3 ori_carga_ingestao.py --events 10000 --duration 300 --check-metas
"""

from __future__ import annotations

import argparse
import csv
import io
import ipaddress
import json
import os
import random
import re
import sys
import time
from collections import Counter
from datetime import datetime, timedelta, timezone

try:
    import resource
except ImportError:  # Windows
    resource = None

# --------------------------------------------------------------------------
# Constantes do laboratório
# --------------------------------------------------------------------------
LAB_NET = ipaddress.ip_network("10.99.0.0/16")
BASE_TS = datetime(2026, 12, 28, 0, 0, 0, tzinfo=timezone.utc)
SEVS = ("low", "medium", "high", "critical")
SEV_W = (0.45, 0.30, 0.20, 0.05)
SEV_NUM = {"low": 2, "medium": 5, "high": 8, "critical": 10}
NUM_SEV = {2: "low", 5: "medium", 8: "high", 10: "critical"}
CATS = ("autenticacao", "rede", "processo", "arquivo", "web", "nuvem", "identidade")
TECHS = ("T1110", "T1078", "T1059", "T1021", "T1566", "T1055", "T1486")
DOMS = (
    "exemplo-teste.local",
    "lab.exemplo-teste.local",
    "corp.exemplo-teste.local",
    "sensor.exemplo-teste.local",
)
FORMATS = ("json", "syslog", "cef", "leef", "csv", "windows_evtx", "cloud")
CSV_HEADER = ["ts", "host", "user", "src_ip", "dst_ip", "severity", "category", "technique", "message"]
LOOPBACK = {"127.0.0.1", "localhost", "::1"}

# Metas oficiais (espelham ori_carga_metas_roteiro.md)
METAS = {
    "eps_total_min": 2000.0,
    "eps_por_formato_min": {
        "json": 400.0,
        "syslog": 400.0,
        "cef": 300.0,
        "leef": 300.0,
        "csv": 300.0,
        "windows_evtx": 150.0,
        "cloud": 150.0,
    },
    "latencia_p95_ms_max": 5.0,
    "latencia_max_ms_max": 25.0,
    "quarentena_pct_max": 2.0,
    "ram_rss_mb_max": 1024.0,
    "cpu_pct_2vcpu_max": 70.0,
}


# --------------------------------------------------------------------------
# Utilidades de medição
# --------------------------------------------------------------------------
def rss_atual_mb() -> float:
    try:
        import psutil  # opcional
        return psutil.Process().memory_info().rss / (1024 * 1024)
    except Exception:
        pass
    try:
        with open("/proc/self/statm", "r") as fh:
            pages = int(fh.read().split()[1])
        return pages * os.sysconf("SC_PAGE_SIZE") / (1024 * 1024)
    except Exception:
        if resource is not None:
            return resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / 1024.0
        return 0.0


def percentil(valores, p):
    if not valores:
        return 0.0
    s = sorted(valores)
    k = int(round((p / 100.0) * (len(s) - 1)))
    k = max(0, min(len(s) - 1, k))
    return s[k]


# --------------------------------------------------------------------------
# Geradores sintéticos (um por formato)
# --------------------------------------------------------------------------
def rnd_ip(rng):
    return "10.99.%d.%d" % (rng.randint(0, 255), rng.randint(1, 254))


def rnd_user(rng):
    return "usuario.teste%02d" % rng.randint(1, 40)


def rnd_host(rng):
    return "host-lab-%02d" % rng.randint(1, 20)


def rnd_sev(rng):
    return rng.choices(SEVS, weights=SEV_W, k=1)[0]


def rnd_cat(rng):
    return rng.choice(CATS)


def rnd_tech(rng):
    return rng.choice(TECHS)


def rnd_dom(rng):
    return rng.choice(DOMS)


def rnd_ts(rng):
    return (BASE_TS + timedelta(seconds=rng.randint(0, 86399))).strftime("%Y-%m-%dT%H:%M:%SZ")


def gen_json(rng, i):
    ev = {
        "event_id": "ori-%08d" % i,
        "timestamp": rnd_ts(rng),
        "host": rnd_host(rng),
        "user": rnd_user(rng),
        "src_ip": rnd_ip(rng),
        "dst_ip": rnd_ip(rng),
        "severity": rnd_sev(rng),
        "category": rnd_cat(rng),
        "technique": rnd_tech(rng),
        "message": "evento sintetico %d em %s" % (i, rnd_dom(rng)),
    }
    return json.dumps(ev, ensure_ascii=False, separators=(",", ":"))


def gen_syslog(rng, i):
    sd = (
        '[ori@9999 src="%s" dst="%s" suser="%s" sev="%s" cat="%s" technique="%s"]'
        % (rnd_ip(rng), rnd_ip(rng), rnd_user(rng), rnd_sev(rng), rnd_cat(rng), rnd_tech(rng))
    )
    return "<134>1 %s %s ori-app %d EVT%06d %s evento sintetico %d %s" % (
        rnd_ts(rng), rnd_host(rng), 1000 + (i % 9000), i, sd, i, rnd_dom(rng)
    )


def gen_cef(rng, i):
    sev = rnd_sev(rng)
    ext = "src=%s dst=%s suser=%s dhost=%s cs1=%s cs2=%s msg=evento_sintetico_%d" % (
        rnd_ip(rng), rnd_ip(rng), rnd_user(rng), rnd_host(rng),
        rnd_cat(rng), rnd_tech(rng), i
    )
    return "CEF:0|ORI|LabSensor|1.0.0|%d|Evento sintetico %d|%d|%s" % (
        1000 + (i % 900), i, SEV_NUM[sev], ext
    )


def gen_leef(rng, i):
    attrs = "^".join([
        "devTime=%s" % rnd_ts(rng),
        "src=%s" % rnd_ip(rng),
        "dst=%s" % rnd_ip(rng),
        "usrName=%s" % rnd_user(rng),
        "hostName=%s" % rnd_host(rng),
        "cat=%s" % rnd_cat(rng),
        "technique=%s" % rnd_tech(rng),
        "sev=%s" % rnd_sev(rng),
        "msg=evento_sintetico_%d" % i,
    ])
    return "LEEF:2.0|ORI|LabSensor|1.0.0|%d|^|%s" % (1000 + (i % 900), attrs)


def gen_csv(rng, i):
    buf = io.StringIO()
    w = csv.writer(buf, lineterminator="")
    w.writerow([
        rnd_ts(rng), rnd_host(rng), rnd_user(rng), rnd_ip(rng), rnd_ip(rng),
        rnd_sev(rng), rnd_cat(rng), rnd_tech(rng),
        "evento sintetico %d %s" % (i, rnd_dom(rng)),
    ])
    return buf.getvalue()


def gen_windows_evtx(rng, i):
    ev = {
        "Event": {
            "System": {
                "Provider": {"Name": "ORI-Lab-Audit"},
                "EventID": rng.choice([4624, 4625, 4688, 5156]),
                "Level": rng.choice([0, 2, 3, 4]),
                "TimeCreated": {"@SystemTime": rnd_ts(rng)},
                "Computer": rnd_host(rng),
                "EventRecordID": i,
            },
            "EventData": {
                "Data": [
                    {"@Name": "TargetUserName", "#text": rnd_user(rng)},
                    {"@Name": "IpAddress", "#text": rnd_ip(rng)},
                    {"@Name": "DestAddress", "#text": rnd_ip(rng)},
                    {"@Name": "Severity", "#text": rnd_sev(rng)},
                    {"@Name": "Category", "#text": rnd_cat(rng)},
                    {"@Name": "Technique", "#text": rnd_tech(rng)},
                    {"@Name": "Message", "#text": "evento sintetico %d %s" % (i, rnd_dom(rng))},
                ]
            },
        }
    }
    return json.dumps(ev, ensure_ascii=False, separators=(",", ":"))


def gen_cloud(rng, i):
    ev = {
        "eventVersion": "1.0",
        "eventID": "cloud-%08d" % i,
        "eventTime": rnd_ts(rng),
        "eventSource": "ori.lab.ficticio",
        "eventName": rng.choice(["ConsoleLogin", "PutObject", "CreateUser", "AttachPolicy"]),
        "region": "lab-01",
        "sourceIPAddress": rnd_ip(rng),
        "destinationIPAddress": rnd_ip(rng),
        "userIdentity": {"userName": rnd_user(rng), "accountId": "000000000000"},
        "host": rnd_host(rng),
        "severity": rnd_sev(rng),
        "category": "nuvem",
        "technique": rnd_tech(rng),
        "message": "evento sintetico %d %s" % (i, rnd_dom(rng)),
    }
    return json.dumps(ev, ensure_ascii=False, separators=(",", ":"))


GENERATORS = {
    "json": gen_json,
    "syslog": gen_syslog,
    "cef": gen_cef,
    "leef": gen_leef,
    "csv": gen_csv,
    "windows_evtx": gen_windows_evtx,
    "cloud": gen_cloud,
}

EXT = {
    "json": "jsonl",
    "syslog": "log",
    "cef": "cef",
    "leef": "leef",
    "csv": "csv",
    "windows_evtx": "jsonl",
    "cloud": "jsonl",
}


# --------------------------------------------------------------------------
# Normalização para o modelo canônico do ORI
# --------------------------------------------------------------------------
class Quarantine(Exception):
    """Evento rejeitado na validação de entrada."""


_SEQ = [0]


def _next_id():
    _SEQ[0] += 1
    return "ori-%08d" % _SEQ[0]


def _validate(c):
    for campo in ("ts", "host", "severity", "category"):
        if not c.get(campo):
            raise Quarantine("campo_ausente:%s" % campo)
    if c["severity"] not in SEVS:
        raise Quarantine("severidade_invalida")
    for campo in ("src_ip", "dst_ip"):
        ip = c.get(campo) or ""
        if not ip:
            continue
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            raise Quarantine("ip_invalido")
        if addr not in LAB_NET:
            raise Quarantine("ip_fora_do_lab")
    return c


def _canon(ts, host, user, src_ip, dst_ip, severity, category, technique, message, source_format):
    c = {
        "event_id": _next_id(),
        "ts": (ts or "").strip(),
        "host": (host or "").strip(),
        "user": (user or "").strip(),
        "src_ip": (src_ip or "").strip(),
        "dst_ip": (dst_ip or "").strip(),
        "severity": (severity or "").strip().lower(),
        "category": (category or "").strip().lower(),
        "technique": (technique or "").strip().upper(),
        "message": (message or "").strip(),
        "source_format": source_format,
        "ingest_ts": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z",
    }
    return _validate(c)


def _kv(text):
    out = {}
    for m in re.finditer(r'([A-Za-z0-9_.@]+)=("[^"]*"|\S+)', text):
        out[m.group(1)] = m.group(2).strip('"')
    return out


def norm_json(line):
    doc = json.loads(line)
    return _canon(
        ts=doc.get("timestamp") or doc.get("ts") or doc.get("@timestamp"),
        host=doc.get("host"),
        user=doc.get("user"),
        src_ip=doc.get("src_ip"),
        dst_ip=doc.get("dst_ip"),
        severity=doc.get("severity"),
        category=doc.get("category"),
        technique=doc.get("technique"),
        message=doc.get("message"),
        source_format="json",
    )


SYSLOG_RE = re.compile(r"^<(\d+)>1\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(\[.*?\])\s*(.*)$")


def norm_syslog(line):
    m = SYSLOG_RE.match(line)
    if not m:
        raise Quarantine("parse_invalido")
    sd = _kv(m.group(7))
    return _canon(
        ts=m.group(2),
        host=m.group(3),
        user=sd.get("suser"),
        src_ip=sd.get("src"),
        dst_ip=sd.get("dst"),
        severity=sd.get("sev"),
        category=sd.get("cat"),
        technique=sd.get("technique"),
        message=m.group(8),
        source_format="syslog",
    )


def norm_cef(line):
    if not line.startswith("CEF:"):
        raise Quarantine("parse_invalido")
    parts = line.split("|", 7)
    if len(parts) < 8:
        raise Quarantine("parse_invalido")
    try:
        sevnum = int(parts[6])
    except ValueError:
        raise Quarantine("severidade_invalida")
    sev = NUM_SEV.get(sevnum)
    if sev is None:
        sev = "low" if sevnum <= 3 else "medium" if sevnum <= 6 else "high" if sevnum <= 8 else "critical"
    ext = _kv(parts[7])
    # Resolução do timestamp CEF (spec da rodada de correção):
    # ts -> rt -> start -> end -> horário de ingestão. CEF frequentemente
    # não traz rt na extensão (o carimbo vem do transporte); sem nenhum
    # dos campos, vale a ingestão com timestamp_source="ingest" — a
    # quarentena (campo_ausente:ts) fica só p/ evento realmente inválido.
    ts = None
    ts_source = "ingest"
    for cand in ("ts", "rt", "start", "end"):
        if ext.get(cand):
            ts = ext[cand]
            ts_source = "cef:%s" % cand
            break
    if ts is None:
        ts = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"
    c = _canon(
        ts=ts,
        host=ext.get("dhost") or ext.get("shost"),
        user=ext.get("suser"),
        src_ip=ext.get("src"),
        dst_ip=ext.get("dst"),
        severity=sev,
        category=ext.get("cs1"),
        technique=ext.get("cs2"),
        message=ext.get("msg"),
        source_format="cef",
    )
    c["timestamp_source"] = ts_source
    return c


def norm_leef(line):
    if not line.startswith("LEEF:"):
        raise Quarantine("parse_invalido")
    parts = line.split("|", 6)
    if len(parts) < 7:
        raise Quarantine("parse_invalido")
    delim = parts[5] or "^"
    ext = _kv(parts[6].replace(delim, " "))
    return _canon(
        ts=ext.get("devTime"),
        host=ext.get("hostName"),
        user=ext.get("usrName"),
        src_ip=ext.get("src"),
        dst_ip=ext.get("dst"),
        severity=ext.get("sev"),
        category=ext.get("cat"),
        technique=ext.get("technique"),
        message=ext.get("msg"),
        source_format="leef",
    )


def norm_csv(line):
    row = next(csv.reader([line]))
    if len(row) < 9:
        raise Quarantine("colunas_insuficientes")
    return _canon(
        ts=row[0], host=row[1], user=row[2], src_ip=row[3], dst_ip=row[4],
        severity=row[5], category=row[6], technique=row[7], message=row[8],
        source_format="csv",
    )


def norm_windows_evtx(line):
    doc = json.loads(line)
    ev = doc.get("Event") or {}
    sysd = ev.get("System") or {}
    data = {}
    for item in ((ev.get("EventData") or {}).get("Data") or []):
        if isinstance(item, dict):
            data[item.get("@Name")] = item.get("#text")
    return _canon(
        ts=(sysd.get("TimeCreated") or {}).get("@SystemTime"),
        host=sysd.get("Computer"),
        user=data.get("TargetUserName"),
        src_ip=data.get("IpAddress"),
        dst_ip=data.get("DestAddress") or data.get("IpAddress"),
        severity=data.get("Severity"),
        category=data.get("Category"),
        technique=data.get("Technique"),
        message=data.get("Message"),
        source_format="windows_evtx",
    )


def norm_cloud(line):
    doc = json.loads(line)
    ident = doc.get("userIdentity") or {}
    return _canon(
        ts=doc.get("eventTime"),
        host=doc.get("host"),
        user=ident.get("userName"),
        src_ip=doc.get("sourceIPAddress"),
        dst_ip=doc.get("destinationIPAddress"),
        severity=doc.get("severity"),
        category=doc.get("category"),
        technique=doc.get("technique"),
        message=doc.get("message"),
        source_format="cloud",
    )


NORMALIZERS = {
    "json": norm_json,
    "syslog": norm_syslog,
    "cef": norm_cef,
    "leef": norm_leef,
    "csv": norm_csv,
    "windows_evtx": norm_windows_evtx,
    "cloud": norm_cloud,
}


def ingest_line(name, line):
    line = line.strip()
    if not line:
        raise Quarantine("linha_vazia")
    return NORMALIZERS[name](line)


# --------------------------------------------------------------------------
# Injeção controlada de defeitos (para validar a rota de quarentena)
# --------------------------------------------------------------------------
def corrupt_line(line, rng):
    if rng.random() < 0.7:
        return line.replace("10.99.", "192.0.2.", 1)
    return line[: max(1, len(line) // 2)]


# --------------------------------------------------------------------------
# Transporte opcional — SOMENTE loopback
# --------------------------------------------------------------------------
def parse_endpoint(valor):
    host, _, porta = valor.partition(":")
    if host not in LOOPBACK:
        raise SystemExit("ERRO: destino externo bloqueado (%s). Use apenas loopback." % host)
    if not porta:
        raise SystemExit("ERRO: porta ausente em %s" % valor)
    return host, int(porta)


# --------------------------------------------------------------------------
# Geração de dataset local
# --------------------------------------------------------------------------
def gerar_dataset(name, n, args, rng, path):
    gen = GENERATORS[name]
    linhas = 0
    total_bytes = 0
    with open(path, "w", encoding="utf-8") as fh:
        if name == "csv":
            fh.write(",".join(CSV_HEADER) + "\n")
        for i in range(1, n + 1):
            line = gen(rng, i)
            if args.fault_rate > 0 and rng.random() < args.fault_rate:
                line = corrupt_line(line, rng)
            fh.write(line + "\n")
            linhas += 1
            total_bytes += len(line) + 1
    return linhas, total_bytes


# --------------------------------------------------------------------------
# Ingestão + medição
# --------------------------------------------------------------------------
def ingerir(name, dataset_path, sink_path, args, duracao):
    lat = []
    motivos = Counter()
    buckets = Counter()
    ingeridos = 0
    quarentena = 0
    emitidos = 0
    rss_pico = rss_atual_mb()

    udp = None
    if args.syslog_udp:
        import socket
        h, p = parse_endpoint(args.syslog_udp)
        udp = (socket.socket(socket.AF_INET, socket.SOCK_DGRAM), (h, p))

    t0 = time.perf_counter()
    cpu0 = time.process_time()
    deadline = (t0 + duracao) if duracao > 0 else None

    with open(sink_path, "a", encoding="utf-8") as sink:
        while True:
            with open(dataset_path, "r", encoding="utf-8") as fh:
                for idx, line in enumerate(fh, 1):
                    if name == "csv" and idx == 1:
                        continue

                    t1 = time.perf_counter()
                    try:
                        c = ingest_line(name, line)
                        dt = (time.perf_counter() - t1) * 1000.0
                        if len(lat) < 200000:
                            lat.append(dt)
                        sink.write(json.dumps(c, ensure_ascii=False, separators=(",", ":")) + "\n")
                        ingeridos += 1
                        if udp is not None and name == "syslog":
                            udp[0].sendto(line.strip().encode("utf-8"), udp[1])
                    except Quarantine as q:
                        quarentena += 1
                        motivos[str(q)] += 1
                    except Exception as e:
                        quarentena += 1
                        motivos["erro_inesperado:%s" % type(e).__name__] += 1

                    emitidos += 1
                    buckets[int(time.perf_counter() - t0)] += 1

                    if emitidos % 500 == 0:
                        r = rss_atual_mb()
                        if r > rss_pico:
                            rss_pico = r

                    if args.sink_delay_ms:
                        time.sleep(args.sink_delay_ms / 1000.0)

                    if args.target_eps:
                        alvo_t = emitidos / float(args.target_eps)
                        decorrido = time.perf_counter() - t0
                        if alvo_t > decorrido:
                            time.sleep(alvo_t - decorrido)

                    if deadline and time.perf_counter() >= deadline:
                        break

            if not deadline or time.perf_counter() >= deadline:
                break

    wall = time.perf_counter() - t0
    cpu_s = time.process_time() - cpu0
    cpu_pct_1core = (cpu_s / wall * 100.0) if wall > 0 else 0.0
    rss_pico = max(rss_pico, rss_atual_mb())

    eps = ingeridos / wall if wall > 0 else 0.0
    bvals = list(buckets.values()) or [0]

    return {
        "eventos_ingeridos": ingeridos,
        "eventos_tentados": emitidos,
        "quarentena": quarentena,
        "quarentena_pct": (quarentena / emitidos * 100.0) if emitidos else 0.0,
        "motivos_quarentena": dict(motivos),
        "wall_s": round(wall, 4),
        "eps_sustentado": round(eps, 2),
        "eps_min_bucket": min(bvals),
        "eps_max_bucket": max(bvals),
        "lat_p50_ms": round(percentil(lat, 50), 4),
        "lat_p95_ms": round(percentil(lat, 95), 4),
        "lat_max_ms": round(max(lat), 4) if lat else 0.0,
        "cpu_s": round(cpu_s, 4),
        "cpu_pct_1core": round(cpu_pct_1core, 2),
        "cpu_pct_2vcpu": round(cpu_pct_1core / 2.0, 2),
        "rss_pico_mb": round(rss_pico, 2),
    }


# --------------------------------------------------------------------------
# Avaliação contra as metas
# --------------------------------------------------------------------------
def avaliar(resultados):
    falhas = []
    eps_total = sum(r["eps_sustentado"] for r in resultados.values())

    if eps_total < METAS["eps_total_min"]:
        falhas.append("EPS total %.1f < %.1f" % (eps_total, METAS["eps_total_min"]))

    for nome, r in resultados.items():
        minimo = METAS["eps_por_formato_min"].get(nome, 0.0)
        if r["eps_sustentado"] < minimo:
            falhas.append("%s: EPS %.1f < %.1f" % (nome, r["eps_sustentado"], minimo))
        if r["lat_p95_ms"] > METAS["latencia_p95_ms_max"]:
            falhas.append("%s: p95 %.2f ms > %.2f ms" % (nome, r["lat_p95_ms"], METAS["latencia_p95_ms_max"]))
        if r["lat_max_ms"] > METAS["latencia_max_ms_max"]:
            falhas.append("%s: lat max %.2f ms > %.2f ms" % (nome, r["lat_max_ms"], METAS["latencia_max_ms_max"]))
        if r["quarentena_pct"] > METAS["quarentena_pct_max"]:
            falhas.append("%s: quarentena %.2f%% > %.2f%%" % (nome, r["quarentena_pct"], METAS["quarentena_pct_max"]))
        if r["rss_pico_mb"] > METAS["ram_rss_mb_max"]:
            falhas.append("%s: RSS %.0f MB > %.0f MB" % (nome, r["rss_pico_mb"], METAS["ram_rss_mb_max"]))
        if r["cpu_pct_2vcpu"] > METAS["cpu_pct_2vcpu_max"]:
            falhas.append("%s: CPU %.1f%% (2 vCPU) > %.1f%%" % (nome, r["cpu_pct_2vcpu"], METAS["cpu_pct_2vcpu_max"]))

    return {
        "status": "APROVADO" if not falhas else "REPROVADO",
        "falhas": falhas,
        "eps_total": round(eps_total, 2),
    }


# --------------------------------------------------------------------------
# Main
# --------------------------------------------------------------------------
def main(argv=None):
    ap = argparse.ArgumentParser(
        description="ORI Teste de Carga e Ingestão — carga local 100% sintética"
    )
    ap.add_argument("--events", type=int, default=2000, help="eventos gerados por formato")
    ap.add_argument("--duration", type=int, default=0, help="segundos de ingestão sustentada (0 = uma passada)")
    ap.add_argument("--formats", default="all", help="all ou lista separada por vírgula")
    ap.add_argument("--outdir", default="./ori_carga_out")
    ap.add_argument("--seed", type=int, default=20261228)
    ap.add_argument("--fault-rate", type=float, default=0.01, help="fração de eventos defeituosos injetados")
    ap.add_argument("--target-eps", type=float, default=0.0, help="teto de EPS por formato (0 = sem limite)")
    ap.add_argument("--sink-delay-ms", type=float, default=0.0)
    ap.add_argument("--syslog-udp", default="", help="loopback host:porta, ex. 127.0.0.1:5514")
    ap.add_argument("--check-metas", action="store_true")
    ap.add_argument("--json-report", default="")
    args = ap.parse_args(argv)

    os.makedirs(args.outdir, exist_ok=True)
    rng = random.Random(args.seed)

    formatos = FORMATS if args.formats == "all" else tuple(
        f.strip() for f in args.formats.split(",") if f.strip()
    )
    for f in formatos:
        if f not in FORMATS:
            raise SystemExit("ERRO: formato desconhecido: %s" % f)

    resultados = {}
    print("ORI Teste de Carga e Ingestão — execução LOCAL e sintética")
    print("outdir=%s  seed=%d  events=%d  duration=%ds" % (args.outdir, args.seed, args.events, args.duration))
    print("-" * 78)

    for nome in formatos:
        dataset = os.path.join(args.outdir, "dataset_%s.%s" % (nome, EXT[nome]))
        sink = os.path.join(args.outdir, "ori_canonico_%s.jsonl" % nome)

        linhas, nbytes = gerar_dataset(nome, args.events, args, rng, dataset)
        res = ingerir(nome, dataset, sink, args, args.duration)
        res["linhas_geradas"] = linhas
        res["bytes_gerados"] = nbytes
        res["dataset"] = dataset
        resultados[nome] = res

        print("%-13s eventos=%d bytes=%d eps=%.1f p50=%.3fms p95=%.3fms max=%.3fms "
              "quar=%.2f%% rss=%.0fMB cpu2vcpu=%.1f%%" % (
                  nome, res["eventos_ingeridos"], nbytes, res["eps_sustentado"],
                  res["lat_p50_ms"], res["lat_p95_ms"], res["lat_max_ms"],
                  res["quarentena_pct"], res["rss_pico_mb"], res["cpu_pct_2vcpu"]))

    veredito = avaliar(resultados)
    print("-" * 78)
    print("EPS total: %.2f | quarentena média: %.2f%% | veredito: %s" % (
        veredito["eps_total"],
        sum(r["quarentena_pct"] for r in resultados.values()) / max(1, len(resultados)),
        veredito["status"],
    ))
    if veredito["falhas"]:
        for f in veredito["falhas"]:
            print("  FALHA:", f)

    relatorio = {
        "agente": "ORI Teste de Carga e Ingestão",
        "gerado_em": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "seed": args.seed,
        "events_por_formato": args.events,
        "duration_s": args.duration,
        "fault_rate": args.fault_rate,
        "metas": METAS,
        "resultados": resultados,
        "veredito": veredito,
    }
    destino = args.json_report or os.path.join(args.outdir, "ori_relatorio_carga.json")
    with open(destino, "w", encoding="utf-8") as fh:
        json.dump(relatorio, fh, ensure_ascii=False, indent=2)
    print("Relatório JSON: %s" % destino)

    if args.check_metas and veredito["status"] != "APROVADO":
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())