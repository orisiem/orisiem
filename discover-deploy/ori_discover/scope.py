# ori_discover/scope.py
"""Escopo de autorização: o motor só toca redes explicitamente autorizadas.

2.15.1: `is_authorized` rejeita explicitamente tipos não textuais (bytes,
listas, dicionários) antes de tentar converter, e `iter_targets` valida cada
IP antes de entregá-lo ao motor. Nenhuma faixa vazia ou curinga é aceita.
"""
from __future__ import annotations

import ipaddress


class UnauthorizedTargetError(PermissionError):
    """Alvo fora das redes autorizadas."""


class AuthorizationScope:
    def __init__(self, allowed, excluded=()):
        self._allowed = tuple(self._net(item, "permitida") for item in (allowed or ()))
        self._excluded = tuple(self._net(item, "excluída") for item in (excluded or ()))
        if not self._allowed:
            raise ValueError("nenhuma rede autorizada configurada: a descoberta não pode ser executada")
        self.truncated = False
        self.total_candidates = 0

    @staticmethod
    def _net(text, role) -> ipaddress.IPv4Network:
        raw = str(text).strip()
        if not raw:
            raise ValueError(f"rede {role} vazia")
        try:
            net = ipaddress.ip_network(raw, strict=False)
        except ValueError as exc:
            raise ValueError(f"rede {role} inválida: {text!r}") from exc
        if net.version != 4:
            raise ValueError(f"somente IPv4 é suportado nesta versão: {text!r}")
        if net.prefixlen == 0:
            raise ValueError(f"rede curinga {text!r} não é permitida: autorize faixas específicas")
        return net

    @property
    def allowed(self) -> tuple:
        return self._allowed

    @property
    def excluded(self) -> tuple:
        return self._excluded

    def is_authorized(self, ip) -> bool:
        if ip is None or isinstance(ip, (bytes, bytearray, dict, list, tuple, set)):
            return False
        try:
            addr = ipaddress.ip_address(str(ip).strip())
        except ValueError:
            return False
        if addr.version != 4:
            return False
        if any(addr in net for net in self._excluded):
            return False
        return any(addr in net for net in self._allowed)

    def require(self, ip) -> None:
        if not self.is_authorized(ip):
            raise UnauthorizedTargetError(f"alvo não autorizado: {ip!r}")

    def iter_targets(self, max_hosts):
        """Enumera apenas IPs autorizados; nunca entrega alvo fora do escopo."""
        limit = int(max_hosts)
        self.truncated = False
        self.total_candidates = 0
        seen = set()
        count = 0
        for net in self._allowed:
            for host in net.hosts():
                ip = str(host)
                if ip in seen:
                    continue
                if any(host in ex for ex in self._excluded):
                    continue
                if not self.is_authorized(ip):
                    continue
                if count >= limit:
                    self.truncated = True
                    return
                seen.add(ip)
                count += 1
                yield ip
        self.total_candidates = count