# tests/test_engine.py
import os
import tempfile
import unittest

from ori_discover.audit import AuditLogger, verify_audit_file
from ori_discover.engine import DiscoveryEngine
from ori_discover.inventory import InventoryStore
from tests.fakes import FakeProbe, fast_limiters, make_config


class EngineTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = self.tmp.name

    def tearDown(self):
        self.tmp.cleanup()

    def _probe(self):
        return FakeProbe(
            alive={"10.10.0.1": "icmp", "10.10.0.2": "tcp"},
            ports={"10.10.0.1": {22, 80, 389}, "10.10.0.2": {445, 3389}},
            banners={("10.10.0.1", 22): "SSH-2.0-OpenSSH_9.6 Ubuntu"},
            hostnames={"10.10.0.1": "srv-login.corp.exemplo.com",
                       "10.10.0.2": "estacao01.corp.exemplo.com"},
            macs={"10.10.0.1": "aa:bb:cc:dd:ee:01"},
            srv={"_ldap._tcp.dc._msdcs.corp.exemplo.com": [
                {"target": "dc01.corp.exemplo.com", "port": 389, "priority": 0, "weight": 100}]},
        )

    def _run(self):
        config = make_config(self.dir)
        audit = AuditLogger(config.audit_path, tenant_id=config.tenant_id, actor="teste")
        inventory = InventoryStore(config.inventory_path)
        host_limiter, port_limiter = fast_limiters()
        probe = self._probe()
        engine = DiscoveryEngine(config, inventory, audit, probe=probe,
                                 host_limiter=host_limiter, port_limiter=port_limiter)
        report = engine.run()
        return config, report, inventory, probe

    def test_descobre_e_classifica_ativos(self):
        config, report, inventory, _ = self._run()
        self.assertEqual(report.scanned_hosts, 6)
        self.assertEqual(report.alive_hosts, 2)
        by_ip = {asset.ip: asset for asset in report.assets}
        self.assertEqual(by_ip["10.10.0.1"].os_family, "linux")
        self.assertEqual(by_ip["10.10.0.2"].os_family, "windows")
        self.assertEqual(by_ip["10.10.0.1"].mac, "aa:bb:cc:dd:ee:01")
        self.assertEqual(by_ip["10.10.0.1"].domain, "corp.exemplo.com")
        self.assertEqual(by_ip["10.10.0.2"].domain, "corp.exemplo.com")
        self.assertTrue(by_ip["10.10.0.1"].asset_id.startswith("ori-"))
        self.assertTrue(by_ip["10.10.0.1"].first_seen)
        self.assertEqual(len(inventory.list(config.tenant_id)), 2)
        inventory.close()

    def test_dominio_confirmado_uma_vez_por_dominio(self):
        _, _, inventory, probe = self._run()
        inventory.close()
        consultas = [call for call in probe.calls if call[0] == "srv"]
        self.assertEqual(len(consultas), 1)

    def test_auditoria_encadeada_valida(self):
        config, *_ = self._run()
        result = verify_audit_file(config.audit_path)
        self.assertTrue(result["ok"], result)
        self.assertGreaterEqual(result["records"], 3)

    def test_nenhuma_sonda_fora_das_redes_autorizadas(self):
        _, _, inventory, probe = self._run()
        inventory.close()
        for ip in probe.probed_ips():
            self.assertTrue(ip.startswith("10.10.0."), ip)
        # Correcao Cyber 2026-12-27: a assercao original (== 2) era incompativel
        # com a varredura ativa — o /29 autorizado tem 6 hosts utilizaveis e o
        # sweep precisa sondar os 6 para achar os 2 vivos (o teste vizinho exige
        # scanned_hosts == 6). A propriedade de seguranca e: nenhuma sonda fora
        # do escopo (assercao acima) e sondas == hosts enumerados do escopo.
        self.assertEqual(len(probe.probed_ips()), 6)


if __name__ == "__main__":
    unittest.main()