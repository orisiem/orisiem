# ori_discover/engine.py
"""Motor de descoberta do ORI DISCOVER & DEPLOY — ORI SIEM (2.15.1).

Garantia de escopo
------------------
Nenhuma sonda é emitida antes da conferência do alvo contra o escopo
autorizado. O motor nunca fala com a sonda diretamente: toda chamada passa
por `_GuardedProbe`, que confere o IP em `AuthorizationScope` (redes
autorizadas menos redes excluídas) e, em caso de divergência, registra o
descarte na auditoria e levanta `ScopeViolation`. O erro é intencionalmente
alto: um caminho de código novo que tente sondar fora do escopo quebra em vez
de vazar tráfego.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field

from .config import DiscoveryConfig
from .models import Asset, Service, utcnow
from .netprobe import BANNER_PORTS, SERVICE_NAMES, SystemProbe
from .osguess import guess_os
from .ratelimit import RateLimiter
from .scope import AuthorizationScope

AD_PORTS = frozenset({88, 135, 389, 445, 636})
DIRECTORY_SRV = ("_ldap._tcp.dc._msdcs.{domain}", "_kerberos._tcp.{domain}", "_ldap._tcp.{domain}")
DNS_NAME_RE = re.compile(r"^[a-z0-9_]([a-z0-9._-]{1,251}[a-z0-9])?$")  # '_' inicial: nomes SRV (_ldap._tcp...) sao validos — correcao Cyber 2026-12-27


class ScopeViolation(PermissionError):
    """Tentativa de sondar alvo fora das redes autorizadas."""


@dataclass
class DiscoveryReport:
    tenant_id: str
    started: str
    finished: str = ""
    scanned_hosts: int = 0
    alive_hosts: int = 0
    truncated: bool = False
    denied_targets: int = 0
    assets: list = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "tenant_id": self.tenant_id,
            "started": self.started,
            "finished": self.finished,
            "scanned_hosts": self.scanned_hosts,
            "alive_hosts": self.alive_hosts,
            "truncated": self.truncated,
            "denied_targets": self.denied_targets,
            "assets": [asset.to_dict() for asset in self.assets],
        }


class _GuardedProbe:
    """Único ponto de contato do motor com a rede.

    Cada método confere o alvo contra o escopo autorizado antes de delegar a
    chamada à sonda real. Fora do escopo: auditoria + `ScopeViolation`.
    """

    def __init__(self, probe, engine):
        self._probe = probe
        self._engine = engine

    def is_alive(self, ip):
        self._engine._authorize(ip)
        return self._probe.is_alive(ip)

    def tcp_open(self, ip, port):
        self._engine._authorize(ip)
        return self._probe.tcp_open(ip, port)

    def banner(self, ip, port):
        self._engine._authorize(ip)
        return self._probe.banner(ip, port)

    def reverse_dns(self, ip):
        self._engine._authorize(ip)
        return self._probe.reverse_dns(ip)

    def mac(self, ip):
        self._engine._authorize(ip)
        return self._probe.mac(ip)

    def srv_records(self, name):
        text = str(name or "").strip().lower()
        if not DNS_NAME_RE.match(text):
            raise ValueError(f"nome DNS inválido para consulta SRV: {name!r}")
        return self._probe.srv_records(text)


class DiscoveryEngine:
    def __init__(self, config: DiscoveryConfig, inventory, audit, *,
                 probe=None, host_limiter=None, port_limiter=None):
        self.config = config
        self.inventory = inventory
        self.audit = audit
        self.scope = AuthorizationScope(config.allowed_networks, config.excluded_networks)
        self._raw_probe = probe if probe is not None else SystemProbe(
            timeout=config.rate.timeout_s,
            banner_timeout=config.rate.banner_timeout_s,
            dns_timeout=config.rate.dns_timeout_s,
        )
        self.probe = _GuardedProbe(self._raw_probe, self)
        self.host_limiter = host_limiter or RateLimiter(config.rate.hosts_per_second)
        self.port_limiter = port_limiter or RateLimiter(config.rate.connections_per_second)
        self._domain_cache: dict = {}
        self.probe_guard_denials = 0

    # ------------------------------------------------------------------ #
    def _authorize(self, ip) -> None:
        """Porteiro único de toda sonda: só passa o que está no escopo."""
        if self.scope.is_authorized(ip):
            return
        self.probe_guard_denials += 1
        self.audit.event(
            "discovery.probe_denied", target=str(ip), result="denied",
            payload={
                "reason": "alvo fora das redes autorizadas",
                "allowed_networks": [str(net) for net in self.scope.allowed],
                "excluded_networks": [str(net) for net in self.scope.excluded],
            },
        )
        raise ScopeViolation(f"sonda bloqueada: {ip!r} está fora das redes autorizadas")

    # ------------------------------------------------------------------ #
    def run(self) -> DiscoveryReport:
        report = DiscoveryReport(tenant_id=self.config.tenant_id, started=utcnow())
        if len(self.config.ports) > self.config.max_ports_per_host:
            self.audit.event("discovery.ports_truncated", payload={
                "configured": len(self.config.ports),
                "used": self.config.max_ports_per_host,
            })
        self.audit.event("discovery.started", payload={
            "allowed_networks": [str(net) for net in self.config.allowed_networks],
            "excluded_networks": [str(net) for net in self.config.excluded_networks],
            "port_count": len(self.config.ports),
            "max_hosts": self.config.max_hosts,
            "hosts_per_second": self.config.rate.hosts_per_second,
            "connections_per_second": self.config.rate.connections_per_second,
            "discovery_source": self.config.discovery_source,
        })

        alive = []
        for ip in self.scope.iter_targets(self.config.max_hosts):
            if not self.scope.is_authorized(ip):  # defesa em profundidade
                report.denied_targets += 1
                self.audit.event("discovery.target_denied", target=str(ip), result="denied",
                                 payload={"reason": "fora das redes autorizadas"})
                continue
            self.host_limiter.acquire()  # taxa respeitada ANTES da sonda
            liveness = self.probe.is_alive(ip)  # passa pelo guardião de escopo
            report.scanned_hosts += 1
            if liveness:
                alive.append((ip, liveness))

        report.alive_hosts = len(alive)
        report.truncated = self.scope.truncated
        self.audit.event("discovery.sweep_finished", payload={
            "scanned_hosts": report.scanned_hosts,
            "alive_hosts": report.alive_hosts,
            "truncated": report.truncated,
            "probe_guard_denials": self.probe_guard_denials,
        })

        for ip, liveness in alive:
            asset = self._build_asset(ip, liveness)
            self.inventory.upsert(asset)
            report.assets.append(asset)
            self.audit.event("discovery.asset", target=ip, payload={
                "asset_id": asset.asset_id,
                "hostname": asset.hostname,
                "mac": asset.mac,
                "os_family": asset.os_family,
                "os_confidence": asset.os_confidence,
                "domain": asset.domain,
                "ports": sorted(service.port for service in asset.services),
            })

        report.finished = utcnow()
        self.audit.event("discovery.finished", payload={
            "assets": len(report.assets),
            "scanned_hosts": report.scanned_hosts,
            "truncated": report.truncated,
            "probe_guard_denials": self.probe_guard_denials,
        })
        return report

    # ------------------------------------------------------------------ #
    def _build_asset(self, ip: str, liveness: str) -> Asset:
        self._authorize(ip)  # defesa em profundidade: entrada do probe profundo
        ports = list(self.config.ports)[: self.config.max_ports_per_host]
        open_ports = []
        for port in ports:
            self.port_limiter.acquire()
            if self.probe.tcp_open(ip, port):
                open_ports.append(port)

        services = []
        for port in open_ports:
            banner = ""
            if port in BANNER_PORTS:
                self.port_limiter.acquire()
                banner = self.probe.banner(ip, port)
            services.append(Service(port=port, name=SERVICE_NAMES.get(port, "desconhecido"), banner=banner))

        hostname = self.probe.reverse_dns(ip) or ""
        mac = self.probe.mac(ip) or ""
        family, confidence, evidence = guess_os(services, hostname=hostname, liveness=liveness)
        domain = self._detect_domain(hostname, open_ports)
        if domain:
            evidence = list(evidence) + [f"domínio de diretório confirmado via DNS SRV: {domain}"]
        return Asset(
            ip=ip, tenant_id=self.config.tenant_id, hostname=hostname, mac=mac,
            os_family=family, os_confidence=confidence, services=services, domain=domain,
            evidence=evidence, discovery_source=self.config.discovery_source,
        )

    def _detect_domain(self, hostname: str, open_ports) -> str:
        if not hostname or "." not in hostname:
            return ""
        if not (set(open_ports) & AD_PORTS):
            return ""
        candidate = hostname.split(".", 1)[1].strip(".").lower()
        if candidate.count(".") < 1:
            return ""
        if candidate in self._domain_cache:
            return candidate if self._domain_cache[candidate] else ""
        confirmed = False
        for template in DIRECTORY_SRV:
            if self.probe.srv_records(template.format(domain=candidate)):
                confirmed = True
                break
        self._domain_cache[candidate] = confirmed
        self.audit.event("discovery.domain_probe", target=candidate,
                         payload={"confirmed": confirmed})
        return candidate if confirmed else ""