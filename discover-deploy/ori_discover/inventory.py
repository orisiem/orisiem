# ori_discover/inventory.py
"""Inventário de ativos descobertos, persistido em SQLite (stdlib)."""
from __future__ import annotations

import json
import os
import sqlite3

from .models import Asset, Service, utcnow

SCHEMA = """
CREATE TABLE IF NOT EXISTS assets (
    asset_id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    ip TEXT NOT NULL,
    hostname TEXT DEFAULT '',
    mac TEXT DEFAULT '',
    os_family TEXT DEFAULT 'unknown',
    os_confidence REAL DEFAULT 0.0,
    domain TEXT DEFAULT '',
    first_seen TEXT NOT NULL,
    last_seen TEXT NOT NULL,
    evidence TEXT DEFAULT '[]',
    discovery_source TEXT DEFAULT 'active-scan',
    UNIQUE (tenant_id, ip)
);
CREATE TABLE IF NOT EXISTS asset_services (
    asset_id TEXT NOT NULL,
    port INTEGER NOT NULL,
    protocol TEXT NOT NULL DEFAULT 'tcp',
    name TEXT DEFAULT '',
    banner TEXT DEFAULT '',
    PRIMARY KEY (asset_id, port, protocol),
    FOREIGN KEY (asset_id) REFERENCES assets(asset_id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_assets_tenant_ip ON assets(tenant_id, ip);
"""

ASSET_COLUMNS = ("asset_id", "tenant_id", "ip", "hostname", "mac", "os_family",
                 "os_confidence", "domain", "first_seen", "last_seen", "evidence",
                 "discovery_source")


class InventoryStore:
    def __init__(self, path: str):
        self.path = str(path)
        directory = os.path.dirname(os.path.abspath(self.path))
        if directory:
            os.makedirs(directory, exist_ok=True)
        self._conn = sqlite3.connect(self.path)
        self._conn.row_factory = sqlite3.Row
        self._conn.execute("PRAGMA foreign_keys = ON")
        self._conn.executescript(SCHEMA)
        self._conn.commit()

    def close(self) -> None:
        try:
            self._conn.close()
        except sqlite3.Error:
            pass

    def upsert(self, asset: Asset) -> None:
        """Insere ou atualiza preservando first_seen e dados já conhecidos."""
        with self._conn:
            self._conn.execute(
                """INSERT INTO assets (asset_id, tenant_id, ip, hostname, mac, os_family,
                        os_confidence, domain, first_seen, last_seen, evidence, discovery_source)
                   VALUES (?,?,?,?,?,?,?,?,?,?,?,?)
                   ON CONFLICT(asset_id) DO UPDATE SET
                       hostname = CASE WHEN excluded.hostname <> '' THEN excluded.hostname ELSE assets.hostname END,
                       mac = CASE WHEN excluded.mac <> '' THEN excluded.mac ELSE assets.mac END,
                       os_family = excluded.os_family,
                       os_confidence = excluded.os_confidence,
                       domain = CASE WHEN excluded.domain <> '' THEN excluded.domain ELSE assets.domain END,
                       last_seen = excluded.last_seen,
                       evidence = excluded.evidence,
                       discovery_source = excluded.discovery_source""",
                (asset.asset_id, asset.tenant_id, asset.ip, asset.hostname, asset.mac,
                 asset.os_family, asset.os_confidence, asset.domain, asset.first_seen,
                 asset.last_seen, json.dumps(list(asset.evidence), ensure_ascii=False),
                 asset.discovery_source),
            )
            self._conn.execute("DELETE FROM asset_services WHERE asset_id = ?", (asset.asset_id,))
            self._conn.executemany(
                "INSERT OR REPLACE INTO asset_services (asset_id, port, protocol, name, banner) VALUES (?,?,?,?,?)",
                [(asset.asset_id, s.port, s.protocol, s.name, s.banner) for s in asset.services],
            )

    def upsert_many(self, assets) -> int:
        count = 0
        for asset in assets:
            self.upsert(asset)
            count += 1
        return count

    def list(self, tenant_id: str) -> list:
        rows = self._conn.execute(
            "SELECT * FROM assets WHERE tenant_id = ? ORDER BY ip", (tenant_id,)
        ).fetchall()
        return [self._row_to_asset(row) for row in rows]

    def get(self, asset_id: str):
        row = self._conn.execute("SELECT * FROM assets WHERE asset_id = ?", (asset_id,)).fetchone()
        return self._row_to_asset(row) if row else None

    def _row_to_asset(self, row: sqlite3.Row) -> Asset:
        services = [
            Service(port=item["port"], protocol=item["protocol"], name=item["name"], banner=item["banner"])
            for item in self._conn.execute(
                "SELECT port, protocol, name, banner FROM asset_services WHERE asset_id = ? ORDER BY port",
                (row["asset_id"],),
            ).fetchall()
        ]
        try:
            evidence = json.loads(row["evidence"] or "[]")
        except ValueError:
            evidence = []
        return Asset(
            ip=row["ip"], tenant_id=row["tenant_id"], hostname=row["hostname"] or "",
            mac=row["mac"] or "", os_family=row["os_family"] or "unknown",
            os_confidence=float(row["os_confidence"] or 0.0), services=services,
            domain=row["domain"] or "", first_seen=row["first_seen"],
            last_seen=row["last_seen"], evidence=list(evidence),
            discovery_source=row["discovery_source"] or "active-scan", asset_id=row["asset_id"],
        )

    def stats(self, tenant_id: str) -> dict:
        assets = self.list(tenant_id)
        by_os, by_domain = {}, {}
        for asset in assets:
            by_os[asset.os_family] = by_os.get(asset.os_family, 0) + 1
            if asset.domain:
                by_domain[asset.domain] = by_domain.get(asset.domain, 0) + 1
        return {"tenant_id": tenant_id, "assets": len(assets), "by_os": by_os,
                "by_domain": by_domain, "generated_at": utcnow()}

    def export_jsonl(self, tenant_id: str, destination: str = None) -> str:
        destination = destination or f"ori_inventory_{tenant_id}.jsonl"
        directory = os.path.dirname(os.path.abspath(destination))
        if directory:
            os.makedirs(directory, exist_ok=True)
        with open(destination, "w", encoding="utf-8") as fh:
            for asset in self.list(tenant_id):
                fh.write(json.dumps(asset.to_dict(), ensure_ascii=False, sort_keys=True) + "\n")
        return destination

    def reconcile(self, tenant_id: str, cmdb_records) -> dict:
        """Reconciliação com registros de CMDB (lista de {ip, hostname})."""
        discovered = {asset.ip: asset for asset in self.list(tenant_id)}
        cmdb = {}
        for record in cmdb_records or []:
            if not isinstance(record, dict):
                continue
            ip = str(record.get("ip", "")).strip()
            if ip:
                cmdb[ip] = record
        matched, discovered_only, cmdb_only = [], [], []
        for ip in sorted(set(discovered) | set(cmdb)):
            if ip in discovered and ip in cmdb:
                found = (discovered[ip].hostname or "").lower()
                expected = str(cmdb[ip].get("hostname", "") or "").lower()
                matched.append({"ip": ip, "hostname_match": found == expected,
                                "discovered_hostname": discovered[ip].hostname,
                                "cmdb_hostname": cmdb[ip].get("hostname", "")})
                if found != expected:
                    discovered_only.append({"ip": ip, "reason": "nome divergente entre inventário descoberto e CMDB"})
            elif ip in discovered:
                discovered_only.append({"ip": ip, "reason": "ativo presente na rede e ausente do CMDB"})
            else:
                cmdb_only.append({"ip": ip, "reason": "ativo no CMDB sem evidência de rede na última descoberta"})
        return {"matched": matched, "discovered_only": discovered_only,
                "cmdb_only": cmdb_only, "generated_at": utcnow()}