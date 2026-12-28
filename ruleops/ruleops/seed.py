"""Dados sinteticos de demonstracao: 3 regras de categorias diferentes."""

from . import operations, rules
from .util import now

DEMO_TENANT = "tnt-demo"


def demo_rules():
    return [
        {
            "id": "rl-demo-brute",
            "name": "Forca bruta em autenticacao SSH",
            "description": "Detecta concentracao de falhas de login SSH a partir da mesma origem.",
            "category": "brute_force",
            "severity": "high",
            "sources": ["auth.ssh", "auth.os"],
            "fields": ["src_ip", "user", "geo", "agent"],
            "thresholds": {"falhas": 8, "janela_minutos": 5},
            "scope": {"ativos": "servidores-linux"},
            "mitre": ["T1110.001"],
        },
        {
            "id": "rl-demo-exfil",
            "name": "Exfiltracao por volume anomalo de saida",
            "description": "Detecta envio de dados acima do limite para destino externo.",
            "category": "exfiltration",
            "severity": "critical",
            "sources": ["net.flow", "proxy.http"],
            "fields": ["host", "src_ip", "dst_ip", "bytes_out"],
            "thresholds": {"bytes_out_mb": 250, "janela_minutos": 15},
            "scope": {"ativos": "estacoes-corporativas"},
            "mitre": ["T1041"],
        },
        {
            "id": "rl-demo-cloud",
            "name": "Criacao de credencial de longa duracao em nuvem",
            "description": "Detecta criacao de chave persistente em conta de nuvem monitorada.",
            "category": "cloud",
            "severity": "medium",
            "sources": ["cloud.audit"],
            "fields": ["identity", "api", "resource", "region"],
            "thresholds": {"criacoes_por_hora": 1},
            "scope": {"contas": ["conta-prod"]},
            "mitre": ["T1098.001"],
        },
    ]


def seed_demo(conn, tenant_id=DEMO_TENANT, actor="adm-demo", ts=None):
    ts = ts or now()
    if not operations.tenant_exists(conn, tenant_id):
        operations.create_tenant(conn, tenant_id, "Tenant de demonstracao",
                                 {"require_approval": False}, actor=actor, ts=ts)
    for subject, role in ((actor, "admin"), ("apr-demo", "approver"),
                          ("ana-demo", "analyst")):
        operations.add_member(conn, tenant_id, subject, role)
    existing = {r["name"] for r in rules.list_rules(conn, tenant_id)}
    created = []
    for spec in demo_rules():
        if spec["name"] in existing:
            continue
        created.append(rules.create_rule(conn, tenant_id, actor, spec, ts=ts))
    enabled = []
    for r in created:
        enabled.append(operations.enable_rule(conn, tenant_id, actor, r["id"], ts=ts))
    return {"tenant_id": tenant_id,
            "created": [r["id"] for r in created],
            "enabled": [e["status"] for e in enabled]}