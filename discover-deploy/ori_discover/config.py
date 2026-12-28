# ori_discover/config.py
"""Configuração e validação do ORI DISCOVER & DEPLOY."""
from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass, field

TENANT_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")

DEFAULT_PORTS = (21, 22, 23, 25, 53, 80, 88, 110, 135, 139, 143, 161, 389, 443, 445,
                 514, 548, 587, 601, 636, 993, 995, 1433, 1521, 2049, 3306, 3389,
                 5432, 5985, 5986, 6379, 8080, 8443, 9100)

RATE_DEFAULTS = {
    "hosts_per_second": 10.0,
    "connections_per_second": 80.0,
    "timeout_s": 1.0,
    "banner_timeout_s": 1.5,
    "dns_timeout_s": 2.0,
}


class ConfigError(ValueError):
    """Configuração inválida."""


@dataclass(frozen=True)
class RateLimit:
    hosts_per_second: float = 10.0
    connections_per_second: float = 80.0
    timeout_s: float = 1.0
    banner_timeout_s: float = 1.5
    dns_timeout_s: float = 2.0

    def validate(self) -> None:
        for name in ("hosts_per_second", "connections_per_second"):
            value = float(getattr(self, name))
            if not (0 < value <= 5000):
                raise ConfigError(f"limite fora da faixa permitida: {name}={value!r} (0 < x <= 5000)")
        for name in ("timeout_s", "banner_timeout_s", "dns_timeout_s"):
            value = float(getattr(self, name))
            if not (0.05 <= value <= 15.0):
                raise ConfigError(f"tempo fora da faixa permitida: {name}={value!r} (0.05–15 s)")


@dataclass
class DiscoveryConfig:
    tenant_id: str = "default"
    allowed_networks: tuple = ()
    excluded_networks: tuple = ()
    ports: tuple = DEFAULT_PORTS
    rate: RateLimit = field(default_factory=RateLimit)
    max_hosts: int = 1024
    max_ports_per_host: int = 64
    inventory_path: str = "var/ori_inventory.db"
    audit_path: str = "var/ori_audit.jsonl"
    installer_dir: str = "installers"
    known_hosts: str = "var/ori_known_hosts"
    dry_run: bool = True
    discovery_source: str = "active-scan"

    ALLOWED_KEYS = {
        "tenant_id", "allowed_networks", "excluded_networks", "ports", "rate",
        "max_hosts", "max_ports_per_host", "inventory_path", "audit_path",
        "installer_dir", "known_hosts", "dry_run", "discovery_source",
    }

    def validate(self) -> None:
        from .scope import AuthorizationScope  # import tardio evita ciclo

        if not TENANT_RE.match(str(self.tenant_id)):
            raise ConfigError("tenant_id inválido (use [A-Za-z0-9._-], até 64 caracteres)")
        try:
            AuthorizationScope(self.allowed_networks, self.excluded_networks)
        except ValueError as exc:
            raise ConfigError(str(exc)) from exc
        if not self.ports:
            raise ConfigError("lista de portas vazia")
        for port in self.ports:
            if not isinstance(port, int) or not (0 < port <= 65535):
                raise ConfigError(f"porta inválida: {port!r}")
        if not (1 <= int(self.max_hosts) <= 65536):
            raise ConfigError("max_hosts fora da faixa (1–65536)")
        if not (1 <= int(self.max_ports_per_host) <= 1024):
            raise ConfigError("max_ports_per_host fora da faixa (1–1024)")
        self.rate.validate()

    @classmethod
    def from_dict(cls, data: dict) -> "DiscoveryConfig":
        if not isinstance(data, dict):
            raise ConfigError("configuração deve ser um objeto JSON")
        unknown = sorted(set(data) - cls.ALLOWED_KEYS)
        if unknown:
            raise ConfigError("chaves desconhecidas na configuração: " + ", ".join(unknown))
        rate_data = data.get("rate") or {}
        if not isinstance(rate_data, dict):
            raise ConfigError("bloco 'rate' deve ser um objeto JSON")
        unknown_rate = sorted(set(rate_data) - set(RATE_DEFAULTS))
        if unknown_rate:
            raise ConfigError("chaves desconhecidas em 'rate': " + ", ".join(unknown_rate))
        merged_rate = dict(RATE_DEFAULTS)
        merged_rate.update({k: float(v) for k, v in rate_data.items()})
        config = cls(
            tenant_id=str(data.get("tenant_id", "default")),
            allowed_networks=_as_tuple(data.get("allowed_networks", ())),
            excluded_networks=_as_tuple(data.get("excluded_networks", ())),
            ports=tuple(int(p) for p in _as_tuple(data.get("ports", DEFAULT_PORTS))),
            rate=RateLimit(**merged_rate),
            max_hosts=int(data.get("max_hosts", 1024)),
            max_ports_per_host=int(data.get("max_ports_per_host", 64)),
            inventory_path=str(data.get("inventory_path", "var/ori_inventory.db")),
            audit_path=str(data.get("audit_path", "var/ori_audit.jsonl")),
            installer_dir=str(data.get("installer_dir", "installers")),
            known_hosts=str(data.get("known_hosts", "var/ori_known_hosts")),
            dry_run=bool(data.get("dry_run", True)),
            discovery_source=str(data.get("discovery_source", "active-scan")),
        )
        config.validate()
        return config

    @classmethod
    def from_file(cls, path: str) -> "DiscoveryConfig":
        with open(path, "r", encoding="utf-8") as fh:
            return cls.from_dict(json.load(fh))

    @classmethod
    def from_env(cls, env=None) -> "DiscoveryConfig":
        env = dict(os.environ if env is None else env)
        networks = _split_csv(env.get("ORI_DISCOVER_ALLOWED_NETWORKS", ""))
        if not networks:
            raise ConfigError("ORI_DISCOVER_ALLOWED_NETWORKS não definido: a descoberta exige redes autorizadas")
        data = {
            "tenant_id": env.get("ORI_DISCOVER_TENANT_ID", "default"),
            "allowed_networks": networks,
            "excluded_networks": _split_csv(env.get("ORI_DISCOVER_EXCLUDED_NETWORKS", "")),
            "ports": [int(p) for p in _split_csv(env.get("ORI_DISCOVER_PORTS", ""))] or DEFAULT_PORTS,
            "max_hosts": int(env.get("ORI_DISCOVER_MAX_HOSTS", "1024")),
            "max_ports_per_host": int(env.get("ORI_DISCOVER_MAX_PORTS_PER_HOST", "64")),
            "inventory_path": env.get("ORI_DISCOVER_INVENTORY_PATH", "var/ori_inventory.db"),
            "audit_path": env.get("ORI_DISCOVER_AUDIT_PATH", "var/ori_audit.jsonl"),
            "installer_dir": env.get("ORI_DISCOVER_INSTALLER_DIR", "installers"),
            "known_hosts": env.get("ORI_DISCOVER_KNOWN_HOSTS", "var/ori_known_hosts"),
            "dry_run": env.get("ORI_DISCOVER_DRY_RUN", "1") not in ("0", "false", "nao", "não"),
            "rate": {
                "hosts_per_second": env.get("ORI_DISCOVER_HOSTS_PER_SECOND", "10"),
                "connections_per_second": env.get("ORI_DISCOVER_CONN_PER_SECOND", "80"),
                "timeout_s": env.get("ORI_DISCOVER_TIMEOUT_S", "1.0"),
                "banner_timeout_s": env.get("ORI_DISCOVER_BANNER_TIMEOUT_S", "1.5"),
                "dns_timeout_s": env.get("ORI_DISCOVER_DNS_TIMEOUT_S", "2.0"),
            },
        }
        return cls.from_dict(data)


def _as_tuple(value) -> tuple:
    if value is None:
        return ()
    if isinstance(value, str):
        return _split_csv(value)
    return tuple(value)


def _split_csv(text: str) -> list:
    return [item.strip() for item in str(text or "").split(",") if item.strip()]