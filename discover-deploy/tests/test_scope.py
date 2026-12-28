# tests/test_scope.py
import unittest

from ori_discover.config import ConfigError, DiscoveryConfig
from ori_discover.scope import AuthorizationScope


class ScopeTests(unittest.TestCase):
    def test_rede_curinga_recusada(self):
        with self.assertRaises(ValueError):
            AuthorizationScope(["0.0.0.0/0"])

    def test_lista_vazia_recusada(self):
        with self.assertRaises(ValueError):
            AuthorizationScope([])

    def test_ipv6_recusado(self):
        with self.assertRaises(ValueError):
            AuthorizationScope(["fe80::/64"])

    def test_autorizacao_por_rede(self):
        scope = AuthorizationScope(["10.0.0.0/30"])
        self.assertTrue(scope.is_authorized("10.0.0.1"))
        self.assertFalse(scope.is_authorized("10.0.1.1"))
        self.assertFalse(scope.is_authorized("texto-invalido"))

    def test_exclusao(self):
        scope = AuthorizationScope(["10.0.0.0/24"], ["10.0.0.0/28"])
        self.assertFalse(scope.is_authorized("10.0.0.5"))
        self.assertTrue(scope.is_authorized("10.0.0.100"))

    def test_iter_targets_respeita_limite(self):
        scope = AuthorizationScope(["10.0.0.0/24"])
        targets = list(scope.iter_targets(5))
        self.assertEqual(len(targets), 5)
        self.assertTrue(scope.truncated)

    def test_iter_targets_sem_truncamento(self):
        scope = AuthorizationScope(["10.0.0.0/29"])
        targets = list(scope.iter_targets(64))
        self.assertEqual(len(targets), 6)
        self.assertFalse(scope.truncated)


class ConfigTests(unittest.TestCase):
    def test_config_sem_redes_falha(self):
        with self.assertRaises(ConfigError):
            DiscoveryConfig.from_dict({"tenant_id": "t", "allowed_networks": []})

    def test_chave_desconhecida_falha(self):
        with self.assertRaises(ConfigError):
            DiscoveryConfig.from_dict({"allowed_networks": ["10.0.0.0/24"], "inexistente": True})

    def test_rate_fora_da_faixa_falha(self):
        with self.assertRaises(ConfigError):
            DiscoveryConfig.from_dict({"allowed_networks": ["10.0.0.0/24"],
                                       "rate": {"hosts_per_second": 0}})

    def test_env_sem_redes_falha(self):
        with self.assertRaises(ConfigError):
            DiscoveryConfig.from_env({})

    def test_env_completo(self):
        config = DiscoveryConfig.from_env({
            "ORI_DISCOVER_ALLOWED_NETWORKS": "10.0.0.0/24, 10.0.1.0/24",
            "ORI_DISCOVER_TENANT_ID": "cliente",
            "ORI_DISCOVER_MAX_HOSTS": "50",
        })
        self.assertEqual(config.tenant_id, "cliente")
        self.assertEqual(len(config.allowed_networks), 2)
        self.assertEqual(config.max_hosts, 50)


if __name__ == "__main__":
    unittest.main()