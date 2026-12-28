"""Fixtures compartilhadas dos testes do ORI VULN REMEDIATION.

Sem rede, sem socket, sem segredo. Usa SQLite e arquivos em diretorio
temporario. Os achados usam ids ORI-EX-* ficticios do catalogo de exemplo.
"""
from __future__ import annotations

import dataclasses as dc
import datetime as dt
import json
import os
import sqlite3
import tempfile

from ori_vulnfix.executor import hydrate_config_steps
from ori_vulnfix.models import UTC, iso
from ori_vulnfix.planner import RemediationPlanner
from ori_vulnfix.policy import PlanPolicy
from ori_vulnfix.resolver import FixResolver
from ori_vulnfix.store import Store

TENANT = "ten_teste"
TENANT_B = "ten_outro"
NOW = dt.datetime(2026, 12, 27, 12, 0, tzinfo=UTC)

_DATA_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..",
                         "data", "fixdb")
CATALOG_PATH = os.path.join(_DATA_DIR, "fixes.json")
INTEL_PATH = os.path.join(_DATA_DIR, "intel.example.json")


def finding_dict(fid="fnd_1", host="10.0.0.5", product="oriweb", version="2.4.49",
                 cves=("ORI-EX-0001",), check_id="ORI-VER-VERSAO-VULNERAVEL",
                 severity="high", status="aberto", criticality="high",
                 exposure="internet", tier="P0", tenant=TENANT,
                 fingerprint="fp_1", port=80):
    """Achado no formato do documento do ori_vulnscan (FindingRef.from_scanner)."""
    return {
        "id": fid, "tenant_id": tenant, "host": host, "port": port,
        "check_id": check_id, "title": f"{product} {version}",
        "severity": severity, "status": status,
        "evidence": {"produto": product, "versao": version},
        "cves": list(cves), "asset_id": "AST-1", "exposure": exposure,
        "criticality": criticality, "priority_tier": tier,
        "priority_score": 50.0, "remediation": "atualize", "fingerprint": fingerprint,
    }


def host_doc(host, tenant=TENANT, group="producao", criticality="high",
             exposure="internet", enabled=True, snapshot_supported=True,
             package_manager="apt", credential_ref=None):
    """Ativo gerenciavel no inventario do ori_vulnfix."""
    return {
        "id": host, "host": host, "tenant_id": tenant, "asset_id": "AST-1",
        "os_family": "linux", "package_manager": package_manager,
        "criticality": criticality, "exposure": exposure, "group": group,
        "credential_ref": credential_ref, "snapshot_supported": snapshot_supported,
        "enabled": enabled,
    }


def make_store(directory=None):
    directory = directory or tempfile.mkdtemp()
    return Store(os.path.join(directory, "fix.db"))


def make_resolver(intel=None):
    resolver = FixResolver(CATALOG_PATH)
    if intel is not None:
        resolver.set_intel(intel)
    elif os.path.isfile(INTEL_PATH):
        with open(INTEL_PATH, "r", encoding="utf-8") as fh:
            resolver.set_intel(json.load(fh))
    return resolver


def make_policy(**kw):
    base = dict(max_hosts_por_lote=10, exigir_snapshot=True, exigir_aprovacao=True,
                parar_em_falha=True, permitir_reboot=True, dry_run=False,
                pilot_percent=20, max_steps=200, window=None)
    base.update(kw)
    return PlanPolicy(**base)


def seed_hosts(store, hosts, tenant=TENANT):
    for doc in hosts:
        store.put(tenant, "host", doc, doc["host"])


def build_plan(store, findings, inventory, policy=None, resolver=None,
               actor="ops", now=NOW, tenant=TENANT, title="plano de teste",
               hydrate=True):
    """Monta o plano (planner), hidrata config e grava no store."""
    policy = policy or make_policy()
    resolver = resolver or make_resolver()
    planner = RemediationPlanner(policy, resolver)
    plan = planner.build_plan(findings, inventory, resolver=resolver,
                              policy=policy, actor=actor, now=now, title=title)
    plan_dict = dc.asdict(plan)
    if hydrate:
        hydrate_config_steps(plan_dict, findings, resolver)
    store.put(tenant, "plan", plan_dict, plan_dict["id"])
    return plan_dict


def write_json(path, payload):
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(payload, fh)
    return path


# ------------------------------------------------- banco simulado do scanner
SCANNER_DDL = """
CREATE TABLE IF NOT EXISTS docs (
  id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, kind TEXT NOT NULL,
  version INTEGER NOT NULL DEFAULT 1, data TEXT NOT NULL,
  created_at TEXT NOT NULL, updated_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS audit (
  seq INTEGER PRIMARY KEY AUTOINCREMENT, ts TEXT NOT NULL, tenant_id TEXT,
  actor TEXT NOT NULL, action TEXT NOT NULL, subject TEXT, detail TEXT NOT NULL,
  prev_hash TEXT NOT NULL, hash TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
"""


def make_scanner_db(path, findings=(), targets=(), tenant=TENANT):
    conn = sqlite3.connect(path)
    conn.executescript(SCANNER_DDL)
    for kind, docs in (("finding", findings), ("target", targets)):
        for doc in docs:
            conn.execute(
                "INSERT INTO docs(id,tenant_id,kind,version,data,created_at,updated_at)"
                " VALUES(?,?,?,1,?,?,?)",
                (doc["id"], tenant, kind, json.dumps(doc), iso(NOW), iso(NOW)))
    conn.commit()
    conn.close()
    return path


def read_scanner_doc(path, doc_id):
    conn = sqlite3.connect(path)
    conn.row_factory = sqlite3.Row
    try:
        row = conn.execute("SELECT data FROM docs WHERE id=?", (doc_id,)).fetchone()
    finally:
        conn.close()
    return json.loads(row["data"]) if row else None