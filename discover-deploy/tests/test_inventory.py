# tests/test_inventory.py
import os
import tempfile
import unittest

from ori_discover.inventory import InventoryStore
from ori_discover.models import Asset, Service


class InventoryTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.store = InventoryStore(os.path.join(self.tmp.name, "inv.db"))

    def tearDown(self):
        self.store.close()
        self.tmp.cleanup()

    def test_preserva_first_seen_e_atualiza_last_seen(self):
        first = Asset(ip="10.0.0.1", tenant_id="t1", hostname="a.local",
                      services=[Service(port=22, name="ssh")], os_family="linux", os_confidence=0.7)
        self.store.upsert(first)
        second = Asset(ip="10.0.0.1", tenant_id="t1", os_family="linux", os_confidence=0.8,
                       services=[Service(port=22, name="ssh"), Service(port=80, name="http")],
                       first_seen="2030-01-01T00:00:00Z", last_seen="2030-01-02T00:00:00Z")
        self.store.upsert(second)
        stored = self.store.list("t1")[0]
        self.assertEqual(stored.first_seen, first.first_seen)
        self.assertEqual(stored.hostname, "a.local")
        self.assertEqual(sorted(s.port for s in stored.services), [22, 80])
        self.assertEqual(stored.os_confidence, 0.8)

    def test_isolamento_por_tenant(self):
        self.store.upsert(Asset(ip="10.0.0.1", tenant_id="t1"))
        self.store.upsert(Asset(ip="10.0.0.1", tenant_id="t2"))
        self.assertEqual(len(self.store.list("t1")), 1)
        self.assertEqual(len(self.store.list("t2")), 1)
        self.assertNotEqual(self.store.list("t1")[0].asset_id, self.store.list("t2")[0].asset_id)

    def test_stats_e_export(self):
        self.store.upsert(Asset(ip="10.0.0.1", tenant_id="t1", os_family="linux", domain="corp.local"))
        self.store.upsert(Asset(ip="10.0.0.2", tenant_id="t1", os_family="windows"))
        stats = self.store.stats("t1")
        self.assertEqual(stats["assets"], 2)
        self.assertEqual(stats["by_os"], {"linux": 1, "windows": 1})
        destination = self.store.export_jsonl("t1", os.path.join(self.tmp.name, "export.jsonl"))
        with open(destination, encoding="utf-8") as fh:
            self.assertEqual(len(fh.read().splitlines()), 2)

    def test_reconciliacao_com_cmdb(self):
        self.store.upsert(Asset(ip="10.0.0.1", tenant_id="t1", hostname="srv01.corp.local"))
        self.store.upsert(Asset(ip="10.0.0.2", tenant_id="t1", hostname="srv02.corp.local"))
        result = self.store.reconcile("t1", [
            {"ip": "10.0.0.1", "hostname": "srv01.corp.local"},
            {"ip": "10.0.0.9", "hostname": "fantasma.corp.local"},
        ])
        self.assertEqual(len(result["matched"]), 1)
        self.assertTrue(result["matched"][0]["hostname_match"])
        reasons = " ".join(item["reason"] for item in result["discovered_only"])
        self.assertIn("ausente do CMDB", reasons)
        self.assertEqual(result["cmdb_only"][0]["ip"], "10.0.0.9")


if __name__ == "__main__":
    unittest.main()