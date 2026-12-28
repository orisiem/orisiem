# tests/helpers.py
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from ruleops import db, documents, operations  # noqa: E402

TS = "2026-01-10T12:00:00Z"

RULE_BRUTE = {
    "id": "rl-brute-1",
    "name": "Forca bruta em autenticacao SSH",
    "description": "Detecta concentracao de falhas de login SSH por origem.",
    "category": "brute_force",
    "severity": "high",
    "sources": ["auth.ssh"],
    "fields": ["src_ip", "user", "geo"],
    "thresholds": {"falhas": 8, "janela_minutos": 5},
    "scope": {"ativos": "servidores-linux"},
    "mitre": ["T1110.001"],
}

RULE_MALWARE = {
    "id": "rl-mal-1",
    "name": "Execucao suspeita em endpoint",
    "description": "Detecta cadeia de processos suspeita em endpoint.",
    "category": "malware",
    "severity": "critical",
    "sources": ["edr.process"],
    "fields": ["host", "process", "cmdline", "hash"],
    "thresholds": {"processos_filhos": 1},
    "scope": {"ativos": "estacoes"},
    "mitre": ["T1204"],
}

RULE_EXFIL = {
    "id": "rl-exf-1",
    "name": "Exfiltracao por volume de saida",
    "description": "Detecta envio anomalo de dados para fora.",
    "category": "exfiltration",
    "severity": "high",
    "sources": ["net.flow", "proxy.http"],
    "fields": ["src_ip", "dst_ip", "bytes_out"],
    "thresholds": {"bytes_out_mb": 250, "janela_minutos": 15},
    "scope": {},
    "mitre": ["T1041"],
}


def _members(conn, tenant):
    for subject, role in (("adm", "admin"), ("ana", "analyst"),
                          ("apr", "approver"), ("view", "viewer")):
        operations.add_member(conn, tenant, subject, role)


def make_env(require_approval=False, tenant="tnt-a", name="Tenant A"):
    conn = db.connect(":memory:")
    db.init_db(conn)
    operations.create_tenant(conn, tenant, name,
                             {"require_approval": require_approval},
                             actor="adm", ts=TS)
    _members(conn, tenant)
    return conn, tenant


def add_tenant(conn, tenant, name, require_approval=False):
    operations.create_tenant(conn, tenant, name,
                             {"require_approval": require_approval},
                             actor="adm", ts=TS)
    _members(conn, tenant)


def version_count(conn, tenant, kind, rule_id):
    return len(documents.list_versions(conn, tenant, kind, rule_id))