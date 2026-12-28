# ori_vulnscan/checks/version_checks.py
"""Verificacoes originais de versao vulneravel, escritas a partir de CVE publicas."""
from __future__ import annotations

import dataclasses as dc

from ..models import Severity
from ..versions import version_in_ranges
from .base import Check, CheckMeta, CheckResult, register


@dc.dataclass(frozen=True)
class VulnEntry:
    key: str
    product: str
    title: str
    severity: Severity
    cves: tuple
    intervals: tuple          # ((min_inclusivo, max_exclusivo), ...)
    remediation: str
    references: tuple


VULN_DB = (
    VulnEntry(
        "APACHE-41773", "apache_httpd",
        "Apache HTTP Server 2.4.49 com path traversal (CVE-2021-41773)",
        Severity.HIGH, ("CVE-2021-41773",), (("2.4.49", "2.4.50"),),
        "Atualize para 2.4.51+ e restrinja o acesso a raiz publicado.",
        ("https://nvd.nist.gov/vuln/detail/CVE-2021-41773",),
    ),
    VulnEntry(
        "APACHE-42013", "apache_httpd",
        "Apache HTTP Server 2.4.50 com path traversal (CVE-2021-42013)",
        Severity.CRITICAL, ("CVE-2021-42013",), (("2.4.50", "2.4.51"),),
        "Atualize para 2.4.51+ e restrinja o acesso a raiz publicado.",
        ("https://nvd.nist.gov/vuln/detail/CVE-2021-42013",),
    ),
    VulnEntry(
        "OPENSSH-6387", "openssh",
        "OpenSSH 8.5p1 a 9.7p1 e vulneravel a race condition no sshd (CVE-2024-6387)",
        Severity.HIGH, ("CVE-2024-6387",), (("8.5p1", "9.8"),),
        "Atualize para OpenSSH 9.8p1+ ou aplique a mitigacao de LoginGraceTime.",
        ("https://nvd.nist.gov/vuln/detail/CVE-2024-6387",),
    ),
    VulnEntry(
        "OPENSSH-15473", "openssh",
        "OpenSSH anterior a 7.8 permite enumeracao de usuarios (CVE-2018-15473)",
        Severity.MEDIUM, ("CVE-2018-15473",), ((None, "7.8"),),
        "Atualize OpenSSH para 7.8+ e desative autenticacao por senha onde for possivel.",
        ("https://nvd.nist.gov/vuln/detail/CVE-2018-15473",),
    ),
    VulnEntry(
        "OPENSSL-0160", "openssl",
        "OpenSSL 1.0.1 a 1.0.1f e vulneravel a Heartbleed (CVE-2014-0160)",
        Severity.HIGH, ("CVE-2014-0160",), (("1.0.1", "1.0.1g"),),
        "Atualize OpenSSL para 1.0.1g+ e revogue chaves e certificados expostos.",
        ("https://nvd.nist.gov/vuln/detail/CVE-2014-0160",),
    ),
    VulnEntry(
        "VSFTPD-2523", "vsftpd",
        "vsftpd 2.3.4 contem backdoor conhecido por banner (CVE-2011-2523)",
        Severity.CRITICAL, ("CVE-2011-2523",), (("2.3.4", "2.3.5"),),
        "Substitua a instalacao por versao 2.3.5+ de fonte oficial e audite o host.",
        ("https://nvd.nist.gov/vuln/detail/CVE-2011-2523",),
    ),
    VulnEntry(
        "PROFTPD-3306", "proftpd",
        "ProFTPD 1.3.5 com mod_copy sem autenticacao (CVE-2015-3306)",
        Severity.CRITICAL, ("CVE-2015-3306",), (("1.3.5", "1.3.6"),),
        "Atualize ProFTPD para 1.3.5a+ e desative mod_copy se nao for usado.",
        ("https://nvd.nist.gov/vuln/detail/CVE-2015-3306",),
    ),
    VulnEntry(
        "SAMBA-7494", "samba",
        "Samba com execucao remota via pipe (CVE-2017-7494)",
        Severity.CRITICAL, ("CVE-2017-7494",),
        (("3.5.0", "4.5.10"), ("4.6.0", "4.6.4")),
        "Atualize Samba para 4.5.10, 4.6.4 ou superior e bloqueie pipes anonimos.",
        ("https://nvd.nist.gov/vuln/detail/CVE-2017-7494",),
    ),
)


@register
class KnownVulnerableVersionCheck(Check):
    meta = CheckMeta(
        id="ORI-VER-VERSAO-VULNERAVEL", family="versao",
        title="Versao conhecida como vulneravel",
        severity=Severity.HIGH,
        description="Casa a versao coletada no banner com faixas publicadas para CVE conhecidas.",
        remediation="Aplique a atualizacao da versao afetada conforme o fabricante.",
    )

    def applies(self, ctx):
        return bool(ctx.service.product and ctx.service.version)

    def run(self, ctx):
        out = []
        for entry in VULN_DB:
            if entry.product != ctx.service.product:
                continue
            if not version_in_ranges(ctx.service.version, entry.intervals):
                continue
            out.append(CheckResult(
                self.meta.id, entry.title, entry.severity, self.meta.family,
                {"produto": ctx.service.product, "versao": ctx.service.version,
                 "faixas": [list(iv) for iv in entry.intervals],
                 "banner": ctx.service.banner[:200]},
                cves=list(entry.cves),
                remediation=entry.remediation,
                references=list(entry.references),
            ))
        return out