"""Utilidades de rede: validacao de destino publico e download HTTPS.

Usadas pelos conectores de saida (webhook, backend) e pelos conectores
de feed. So aceitam HTTPS; recusam host interno, loopback e link-local;
nao seguem redirecionamento (um 302 poderia levar a requisicao a destino
interno).

Quando o host e um **nome** (nao IP literal), ``check_public_https``
resolve o DNS por padrao e recusa se algum endereco for interno. Passe
``resolve=False`` apenas em testes offline ou quando a resolucao nao
estiver disponivel.
"""
from __future__ import annotations

import ipaddress
import socket
import time
import urllib.request
from urllib.parse import urlsplit

from .errors import ConnectorError

_INTERNAL_NETS = tuple(
    ipaddress.ip_network(net)
    for net in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8",
                "169.254.0.0/16", "::1/128", "fe80::/10", "fc00::/7")
)


def is_internal_ip(value: str) -> bool:
    """True para IP interno, loopback ou link-local (valor nao-IP tambem conta).

    Use apenas com IP ja validado ou quando o valor invalido deva ser tratado
    como inseguro. Para hostnames, use :func:`check_public_https`.
    """
    try:
        parsed = ipaddress.ip_address(str(value).strip("[]"))
    except ValueError:
        return True
    if parsed.version == 6 and parsed.ipv4_mapped is not None:
        parsed = parsed.ipv4_mapped
    return any(parsed in net for net in _INTERNAL_NETS if parsed.version == net.version)


def is_ip_literal(value: str) -> bool:
    """True se o texto for um IP (v4 ou v6) valido."""
    try:
        ipaddress.ip_address(str(value).strip("[]"))
    except ValueError:
        return False
    return True


def check_public_https(url: str, resolve: bool = True) -> None:
    """Recusa URL que nao seja https, host interno ou que resolva para interno.

    `resolve=True` (padrao) faz resolucao DNS do nome e recusa se qualquer
    endereco resolvido for interno. `resolve=False` aceita o nome sem
    resolver (uso em testes offline).
    """
    parts = urlsplit(url)
    if parts.scheme != "https":
        raise ConnectorError("URL exige https://")
    host = parts.hostname
    if not host:
        raise ConnectorError("URL sem host valido")
    if host == "localhost" or host.endswith((".local", ".internal", ".localhost")):
        raise ConnectorError(f"host interno recusado: {host}")
    if is_ip_literal(host):
        if is_internal_ip(host):
            raise ConnectorError(f"destino interno recusado: {host}")
        return
    if not resolve:
        return
    try:
        infos = socket.getaddrinfo(host, parts.port or 443, type=socket.SOCK_STREAM)
    except OSError as exc:
        raise ConnectorError(f"nao foi possivel resolver {host!r}: {exc}") from exc
    for info in infos:
        if is_internal_ip(str(info[4][0])):
            raise ConnectorError(f"destino interno recusado: {info[4][0]}")


class NoRedirect(urllib.request.HTTPRedirectHandler):
    """Recusa redirecionamentos: um 302 pode levar a requisicao a destino interno."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise ConnectorError(f"redirecionamento recusado ({code})")


def fetch_text(url: str, timeout: float = 30.0, retries: int = 2) -> str:
    """Baixa texto de uma URL HTTPS publica, com backoff simples entre tentativas."""
    check_public_https(url)
    request = urllib.request.Request(
        url, headers={"User-Agent": "orisiem (feed-sync)"})
    opener = urllib.request.build_opener(NoRedirect)
    last: Exception | None = None
    for attempt in range(max(1, int(retries) + 1)):
        try:
            with opener.open(request, timeout=timeout) as resp:  # noqa: S310
                charset = resp.headers.get_content_charset() or "utf-8"
                return resp.read().decode(charset, errors="replace")
        except ConnectorError:
            raise
        except Exception as exc:  # noqa: BLE001
            last = exc
            if attempt < retries:
                time.sleep(min(2 ** attempt, 8))
    raise ConnectorError(f"falha ao baixar {url}: {last}")
