"""Checks de software em fim de vida (datas publicas de ciclo de vida)."""
from __future__ import annotations

import dataclasses as dc
import datetime as dt

from ..models import Severity
from ..versions import cycle_matches
from .base import Check, CheckContext, CheckMeta, CheckResult, register

#: Tolerancia apos a data de fim de vida antes de marcar o achado.
#: Ciclo que acabou de sair de suporte entra em migracao; evita alarme
#: imediato no dia seguinte ao EOL. Ciclos antigos seguem marcados.
EOL_GRACE_DAYS = 90


@dc.dataclass(frozen=True)
class EolEntry:
    product: str
    cycle: str
    eol: str
    source: str
    note: str = ""


#: Base original consolidada. Fontes primarias indicadas em cada linha.
EOL_DB = (
    EolEntry("apache_httpd", "2.2", "2018-01-01", "https://httpd.apache.org/"),
    EolEntry("openssl", "1.0.2", "2019-12-31", "https://www.openssl.org/policies/om/"),
    EolEntry("openssl", "1.1.1", "2023-09-11", "https://www.openssl.org/policies/om/"),
    EolEntry("php", "5.6", "2018-12-31", "https://www.php.net/eol.php"),
    EolEntry("php", "7.0", "2019-01-10", "https://www.php.net/eol.php"),
    EolEntry("php", "7.1", "2019-12-01", "https://www.php.net/eol.php"),
    EolEntry("php", "7.2", "2020-11-30", "https://www.php.net/eol.php"),
    EolEntry("php", "7.3", "2021-12-06", "https://www.php.net/eol.php"),
    EolEntry("php", "7.4", "2022-11-28", "https://www.php.net/eol.php"),
    EolEntry("php", "8.0", "2023-11-26", "https://www.php.net/eol.php"),
    EolEntry("php", "8.1", "2025-12-31", "https://www.php.net/eol.php"),
    EolEntry("python", "2.7", "2020-01-01", "https://www.python.org/dev/peps/pep-0373/"),
    EolEntry("python", "3.6", "2021-12-23", "https://www.python.org/dev/peps/pep-0494/"),
    EolEntry("python", "3.7", "2023-06-27", "https://www.python.org/dev/peps/pep-0537/"),
    EolEntry("python", "3.8", "2024-10-07", "https://www.python.org/dev/peps/pep-0569/"),
    EolEntry("python", "3.9", "2025-10-31", "https://www.python.org/dev/peps/pep-0596/"),
    EolEntry("python", "3.10", "2026-10-31", "https://www.python.org/dev/peps/pep-0619/"),
    EolEntry("postgresql", "9.6", "2021-11-11", "https://www.postgresql.org/support/versioning/"),
    EolEntry("postgresql", "10", "2022-11-10", "https://www.postgresql.org/support/versioning/"),
    EolEntry("postgresql", "11", "2023-11-09", "https://www.postgresql.org/support/versioning/"),
    EolEntry("postgresql", "12", "2024-11-14", "https://www.postgresql.org/support/versioning/"),
    EolEntry("postgresql", "13", "2025-11-13", "https://www.postgresql.org/support/versioning/"),
    EolEntry("postgresql", "14", "2026-11-12", "https://www.postgresql.org/support/versioning/"),
    EolEntry("mysql", "5.7", "2023-10-21", "https://www.mysql.com/support/"),
    EolEntry("mysql", "8.0", "2026-04-30", "https://www.mysql.com/support/",
             "fim do suporte premier; suporte estendido e pago"),
    EolEntry("tomcat", "7", "2021-03-31", "https://tomcat.apache.org/tomcat-7.0-doc/index.html"),
    EolEntry("tomcat", "8.5", "2024-03-31", "https://tomcat.apache.org/tomcat-8.5-doc/index.html"),
    EolEntry("ubuntu", "16.04", "2021-04-30", "https://ubuntu.com/about/release-cycle"),
    EolEntry("ubuntu", "18.04", "2023-05-31", "https://ubuntu.com/about/release-cycle"),
    EolEntry("ubuntu", "20.04", "2025-05-31", "https://ubuntu.com/about/release-cycle"),
    EolEntry("debian", "9", "2022-06-30", "https://wiki.debian.org/LTS"),
    EolEntry("debian", "10", "2024-06-30", "https://wiki.debian.org/LTS"),
    EolEntry("debian", "11", "2026-08-31", "https://wiki.debian.org/LTS"),
    EolEntry("centos", "7", "2024-06-30", "https://wiki.centos.org/About/Product"),
    EolEntry("centos", "8", "2021-12-31", "https://wiki.centos.org/About/Product"),
    EolEntry("microsoft_iis", "7.5", "2020-10-13", "https://learn.microsoft.com/lifecycle/"),
    EolEntry("microsoft_iis", "8.0", "2016-10-11", "https://learn.microsoft.com/lifecycle/"),
    EolEntry("microsoft_iis", "8.5", "2023-10-10", "https://learn.microsoft.com/lifecycle/"),
)


def eol_entries_for(product: str, version: str) -> list:
    out = []
    for entry in EOL_DB:
        if entry.product != product:
            continue
        if version and not cycle_matches(version, entry.cycle):
            continue
        out.append(entry)
    return out


@register
class EndOfLifeCheck(Check):
    meta = CheckMeta(
        id="ORI-CFG-EOL", family="eol",
        title="Software em fim de vida (sem atualizacoes de seguranca)",
        severity=Severity.MEDIUM,
        description="Versao em ciclo sem suporte: nao recebe mais correcoes de seguranca.",
        remediation="Planeje atualizacao de ciclo (upgrade de versao maior) ou isolamento do ativo.",
    )

    def applies(self, ctx):
        return bool(ctx.service.product and ctx.service.version)

    def run(self, ctx):
        today = ctx.now.date()
        out = []
        for entry in eol_entries_for(ctx.service.product, ctx.service.version):
            eol_date = dt.date.fromisoformat(entry.eol)
            # Tolerancia apos o EOL: ciclo recem-saido de suporte nao e marcado
            # na hora (EOL_GRACE_DAYS). Ciclos mais antigos seguem marcados.
            if today <= eol_date + dt.timedelta(days=EOL_GRACE_DAYS):
                continue
            out.append(CheckResult(
                self.meta.id, f"{self.meta.title}: {entry.product} {entry.cycle}",
                self.meta.severity, self.meta.family,
                {"produto": entry.product, "ciclo": entry.cycle, "eol": entry.eol,
                 "dias_desde_eol": (today - eol_date).days,
                 "tolerancia_dias": EOL_GRACE_DAYS,
                 "observacao": entry.note,
                 "versao_detectada": ctx.service.version},
                remediation=self.meta.remediation,
                references=[entry.source],
            ))
        return out