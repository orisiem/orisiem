
"""Gerador deterministico de eventos sinteticos do ORI SIEM (synth.py).

Usado pelos testes e pelo servidor de demonstracao. Nunca usa dados reais.
"""
from __future__ import annotations

import random
from datetime import datetime, timedelta, timezone

USERS = ["alice", "bob", "carol", "dave", "erwin", "frank", "grace", "heidi", "ivan", "judy"]
HOSTS = ["web-01", "web-02", "db-01", "app-01", "bastion-01"]
IPS = ["10.0.0.%d" % i for i in range(5, 40)] + ["192.168.1.%d" % i for i in range(10, 40)] + \
      ["203.0.113.%d" % i for i in range(1, 40)]
URLS = ["/login", "/admin", "/api/v1/events", "/static/app.js"]
PROCS = ["cmd.exe", "powershell.exe", "bash", "curl"]


def generate_events(count=20000, tenants=("t-alpha", "t-beta"), seed=42, end=None, window_hours=24):
    rnd = random.Random(seed)
    end = end or datetime.now(timezone.utc).replace(microsecond=0)
    start = end - timedelta(hours=window_hours)
    events = []
    for i in range(count):
        ts = start + timedelta(seconds=rnd.random() * window_hours * 3600)
        tenant = tenants[i % len(tenants)]
        ev = {
            "event_id": "evt-%07d" % i,
            "tenant_id": tenant,
            "@timestamp": ts.strftime("%Y-%m-%dT%H:%M:%SZ"),
        }
        kind = rnd.random()
        if kind < 0.45:
            user = rnd.choice(USERS)
            ok = rnd.random() < 0.7
            ev.update(event_type="auth", action="login",
                      outcome="success" if ok else "failure", user=user,
                      host=rnd.choice(HOSTS), src_ip=rnd.choice(IPS),
                      severity="low" if ok else "medium",
                      message=("login ok para " if ok else "failed password for ") + user)
        elif kind < 0.75:
            status = rnd.choice([200, 200, 200, 301, 404, 500])
            ev.update(event_type="http", action="request",
                      outcome="success" if status < 400 else "failure",
                      user=rnd.choice(USERS), src_ip=rnd.choice(IPS), dst_ip=rnd.choice(IPS),
                      http_method=rnd.choice(["GET", "POST"]), http_status=status,
                      url=rnd.choice(URLS), bytes=rnd.randint(120, 90000),
                      severity="info" if status < 400 else "medium",
                      message="GET %s %d" % (rnd.choice(URLS), status))
        elif kind < 0.9:
            ev.update(event_type="network", action=rnd.choice(["allow", "deny"]), outcome="success",
                      src_ip=rnd.choice(IPS), dst_ip=rnd.choice(IPS),
                      dst_port=rnd.choice([22, 53, 80, 443, 3389]),
                      protocol=rnd.choice(["tcp", "udp"]), bytes=rnd.randint(60, 500000),
                      severity="low", message="conexao de rede")
        else:
            ev.update(event_type="process", action="exec", outcome="success",
                      user=rnd.choice(USERS), host=rnd.choice(HOSTS),
                      process_name=rnd.choice(PROCS), process_cmdline="cmd /c whoami",
                      parent_process="explorer.exe",
                      severity=rnd.choice(["high", "critical"]),
                      message="execucao de processo suspeito")
        if rnd.random() < 0.15:
            ev.pop("user", None)
        if rnd.random() < 0.10:
            ev.pop("src_ip", None)
        if rnd.random() < 0.05:
            ev["user"] = None
        events.append(ev)
    events.sort(key=lambda e: e["@timestamp"])
    return events
