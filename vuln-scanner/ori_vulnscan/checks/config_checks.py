# ori_vulnscan/checks/config_checks.py
"""Checks de configuracao insegura e exposicao de servicos."""
from __future__ import annotations

import re

from ..models import Severity
from .base import Check, CheckContext, CheckMeta, CheckResult, register

REQUIRED_HEADERS = ("x-content-type-options", "x-frame-options", "content-security-policy")

MGMT_PORTS = {
    23: ("Telnet exposto (administracao em texto claro)", Severity.HIGH),
    3389: ("RDP exposto", Severity.HIGH),
    5900: ("VNC exposto", Severity.HIGH),
    445: ("SMB exposto", Severity.HIGH),
    2375: ("API do Docker sem TLS exposta", Severity.HIGH),
    21: ("FTP em texto claro exposto", Severity.MEDIUM),
    1433: ("MSSQL exposto", Severity.MEDIUM),
    1521: ("Oracle exposto", Severity.MEDIUM),
    3306: ("MySQL exposto", Severity.MEDIUM),
    5432: ("PostgreSQL exposto", Severity.MEDIUM),
    6379: ("Redis exposto", Severity.MEDIUM),
    9200: ("Elasticsearch exposto", Severity.MEDIUM),
    11211: ("Memcached exposto", Severity.MEDIUM),
    27017: ("MongoDB exposto", Severity.MEDIUM),
}


@register
class HttpSecurityHeadersCheck(Check):
    meta = CheckMeta(
        id="ORI-CFG-HTTP-CABECALHOS", title="Cabecalhos de seguranca HTTP ausentes",
        family="config", severity=Severity.LOW,
        description="Resposta HTTP sem cabecalhos basicos de endurecimento.",
        remediation="Publique X-Content-Type-Options, X-Frame-Options, Content-Security-Policy e Strict-Transport-Security.",
    )

    def applies(self, ctx):
        return ctx.service.http is not None and bool(ctx.service.http.headers)

    def run(self, ctx):
        headers = ctx.service.http.headers
        missing = [name for name in REQUIRED_HEADERS if name not in headers]
        if ctx.service.tls is not None and "strict-transport-security" not in headers:
            missing.append("strict-transport-security")
        if not missing:
            return []
        return [CheckResult(
            self.meta.id, self.meta.title, self.meta.severity, self.meta.family,
            {"faltando": missing, "status": ctx.service.http.status},
            remediation=self.meta.remediation,
        )]


@register
class HttpBannerCheck(Check):
    meta = CheckMeta(
        id="ORI-CFG-HTTP-BANNER", title="Servidor HTTP expoe versao no cabecalho",
        family="config", severity=Severity.LOW,
        description="O cabecalho Server revela produto e versao exatos.",
        remediation="Remova ou ofusque o cabecalho Server (ex.: ServerTokens Prod).",
    )

    def applies(self, ctx):
        return ctx.service.http is not None and bool(ctx.service.http.server)

    def run(self, ctx):
        server = ctx.service.http.server
        if not re.search(r"\d+\.\d+", server):
            return []
        return [CheckResult(
            self.meta.id, self.meta.title, self.meta.severity, self.meta.family,
            {"server": server}, remediation=self.meta.remediation,
        )]


@register
class CleartextHttpCheck(Check):
    meta = CheckMeta(
        id="ORI-CFG-HTTP-SEM-TLS", title="Servico HTTP sem TLS",
        family="config", severity=Severity.LOW,
        description="O servico responde HTTP em texto claro na porta observada.",
        remediation="Ative TLS e redirecione 80 para 443.",
    )

    def applies(self, ctx):
        return ctx.service.http is not None and ctx.service.tls is None

    def run(self, ctx):
        return [CheckResult(
            self.meta.id, self.meta.title, self.meta.severity, self.meta.family,
            {"porta": ctx.port, "servidor": ctx.service.http.server},
            remediation=self.meta.remediation,
        )]


@register
class ExposedServiceCheck(Check):
    meta = CheckMeta(
        id="ORI-CFG-PORTA-EXPOSTA", title="Servico sensivel acessivel na rede",
        family="config", severity=Severity.MEDIUM,
        description="Porta de administracao ou banco de dados acessivel no escopo varrido.",
        remediation="Restrinja por firewall/politica de rede e exponha apenas a carga necessaria.",
    )

    def applies(self, ctx):
        return ctx.port in MGMT_PORTS

    def run(self, ctx):
        title, severity = MGMT_PORTS[ctx.port]
        return [CheckResult(
            self.meta.id, title, severity, self.meta.family,
            {"porta": ctx.port, "servico": ctx.service.service,
             "exposicao": ctx.target.exposure, "banner": ctx.service.banner[:160]},
            remediation=self.meta.remediation,
        )]


@register
class SnmpPublicCheck(Check):
    meta = CheckMeta(
        id="ORI-CFG-SNMP-PUBLIC", title="SNMP com community public",
        family="config", severity=Severity.MEDIUM,
        description="GET SNMPv1 com community public respondeu: informacao de inventario exposta.",
        remediation="Troque a community, prefira SNMPv3 com autenticacao e restrinja por ACL.",
    )

    def applies(self, ctx):
        return ctx.port == 161 and bool(ctx.policy.allow_snmp_probe)

    def run(self, ctx):
        text = ctx.transport.snmp_probe(ctx.host, "public", ctx.policy.intensity.get("timeout_s", 1.5))
        if not text:
            return []
        return [CheckResult(
            self.meta.id, self.meta.title, self.meta.severity, self.meta.family,
            {"sysdescr": text[:160]}, remediation=self.meta.remediation,
        )]