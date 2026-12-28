"""Checks de TLS e certificado (X.509 / RFC 5280 / RFC 8996)."""
from __future__ import annotations

import datetime as dt
import ipaddress

from ..models import Severity, parse_iso
from .base import Check, CheckContext, CheckMeta, CheckResult, register

WEAK_SIG = {"md5WithRSAEncryption", "sha1WithRSAEncryption", "ecdsa-with-SHA1"}
EXPIRY_WARN_DAYS = 30


def _has_tls(ctx: CheckContext) -> bool:
    return ctx.service.tls is not None


def _is_ip(text: str) -> bool:
    try:
        ipaddress.ip_address(text)
        return True
    except ValueError:
        return False


def hostname_matches(host: str, tls) -> bool:
    """Compara o host acessado com SAN/CN do certificado (RFC 6125).

    - host e IP: casa por igualdade de IP em qualquer SAN (ou CN quando nao
      ha SAN). Nenhum nome igual ao IP = divergencia.
    - host e nome: casa exato com SAN (ou CN quando nao ha SAN) ou wildcard
      `*.dominio` de um nivel.
    """
    host = (host or "").strip().lower()
    if not host:
        return True

    san = [str(n).strip().lower() for n in (tls.san or []) if str(n).strip()]
    names = list(san)
    if not names and tls.subject_cn:
        names.append(str(tls.subject_cn).strip().lower())
    if not names:
        return False

    if _is_ip(host):
        host_ip = ipaddress.ip_address(host)
        for name in names:
            try:
                if ipaddress.ip_address(name) == host_ip:
                    return True
            except ValueError:
                continue
        return False

    for name in names:
        name = name.lstrip(".")
        if name == host:
            return True
        if name.startswith("*."):
            suffix = name[1:]                     # ".dominio"
            if host.endswith(suffix) and host.count(".") == name.count("."):
                return True
    return False


@register
class CertExpiredCheck(Check):
    meta = CheckMeta(
        id="ORI-TLS-CERT-EXPIRADO", title="Certificado TLS expirado", family="tls",
        severity=Severity.HIGH,
        description="O certificado apresentado esta fora do periodo de validade (RFC 5280 6.1.3).",
        remediation="Renove o certificado e ative renovacao automatica (ex.: ACME) com alerta de 30 dias.",
        references=("https://www.rfc-editor.org/rfc/rfc5280",),
    )

    def applies(self, ctx):
        return _has_tls(ctx) and bool(ctx.service.tls.not_after)

    def run(self, ctx):
        expired_at = parse_iso(ctx.service.tls.not_after)
        if expired_at <= ctx.now:
            return [CheckResult(
                self.meta.id, self.meta.title, self.meta.severity, self.meta.family,
                {"host": ctx.host, "port": ctx.port, "not_after": ctx.service.tls.not_after,
                 "subject_cn": ctx.service.tls.subject_cn},
                remediation=self.meta.remediation, references=list(self.meta.references),
            )]
        return []


@register
class CertExpiringCheck(Check):
    meta = CheckMeta(
        id="ORI-TLS-CERT-EXPIRANDO", title="Certificado TLS proximo do vencimento",
        family="tls", severity=Severity.MEDIUM,
        description="Certificado expira em menos de 30 dias.",
        remediation="Agende a renovacao antes do vencimento.",
        references=("https://www.rfc-editor.org/rfc/rfc5280",),
    )

    def applies(self, ctx):
        return _has_tls(ctx) and bool(ctx.service.tls.not_after)

    def run(self, ctx):
        delta = parse_iso(ctx.service.tls.not_after) - ctx.now
        if dt.timedelta(0) < delta <= dt.timedelta(days=EXPIRY_WARN_DAYS):
            return [CheckResult(
                self.meta.id, self.meta.title, self.meta.severity, self.meta.family,
                {"not_after": ctx.service.tls.not_after, "dias_restantes": delta.days},
                remediation=self.meta.remediation, references=list(self.meta.references),
            )]
        return []


@register
class CertSelfSignedCheck(Check):
    meta = CheckMeta(
        id="ORI-TLS-CERT-AUTOASSINADO", title="Certificado TLS autoassinado",
        family="tls", severity=Severity.MEDIUM,
        description="Subject e issuer identicos: qualquer cliente rejeitara a cadeia.",
        remediation="Emita certificado de AC publica ou distribua a CA interna no trust store.",
    )

    def applies(self, ctx):
        return _has_tls(ctx)

    def run(self, ctx):
        if not ctx.service.tls.self_signed:
            return []
        return [CheckResult(
            self.meta.id, self.meta.title, self.meta.severity, self.meta.family,
            {"subject_cn": ctx.service.tls.subject_cn, "issuer_cn": ctx.service.tls.issuer_cn},
            remediation=self.meta.remediation, references=list(self.meta.references),
        )]


@register
class CertWeakSignatureCheck(Check):
    meta = CheckMeta(
        id="ORI-TLS-CERT-ASSINATURA-FRACA", title="Certificado TLS com assinatura fraca",
        family="tls", severity=Severity.MEDIUM,
        description="Algoritmo de assinatura MD5/SHA-1 descontinuado para certificados.",
        remediation="Reemita o certificado com SHA-256 ou superior.",
        references=("https://www.rfc-editor.org/rfc/rfc5280",),
    )

    def applies(self, ctx):
        return _has_tls(ctx) and bool(ctx.service.tls.sig_alg)

    def run(self, ctx):
        if ctx.service.tls.sig_alg not in WEAK_SIG:
            return []
        return [CheckResult(
            self.meta.id, self.meta.title, self.meta.severity, self.meta.family,
            {"sig_alg": ctx.service.tls.sig_alg},
            remediation=self.meta.remediation, references=list(self.meta.references),
        )]


@register
class CertWeakKeyCheck(Check):
    meta = CheckMeta(
        id="ORI-TLS-CERT-CHAVE-FRACA", title="Certificado TLS com chave fraca",
        family="tls", severity=Severity.MEDIUM,
        description="Chave RSA menor que 2048 bits ou EC menor que 224 bits.",
        remediation="Reemita o certificado com RSA 2048+ ou ECDSA P-256+.",
    )

    def applies(self, ctx):
        return _has_tls(ctx) and bool(ctx.service.tls.key_bits)

    def run(self, ctx):
        tls = ctx.service.tls
        weak = (tls.key_type == "RSA" and tls.key_bits < 2048) or \
               (tls.key_type == "EC" and tls.key_bits < 224)
        if not weak:
            return []
        return [CheckResult(
            self.meta.id, self.meta.title, self.meta.severity, self.meta.family,
            {"key_type": tls.key_type, "key_bits": tls.key_bits},
            remediation=self.meta.remediation, references=list(self.meta.references),
        )]


@register
class CertHostnameCheck(Check):
    meta = CheckMeta(
        id="ORI-TLS-CERT-HOSTNAME", title="Certificado TLS nao corresponde ao host",
        family="tls", severity=Severity.MEDIUM,
        description="Nenhum SAN/CN casou com o host acessado (RFC 6125).",
        remediation="Emita certificado com SAN correto para o nome publicado.",
        references=("https://www.rfc-editor.org/rfc/rfc6125",),
    )

    def applies(self, ctx):
        return _has_tls(ctx) and bool(ctx.service.tls.san or ctx.service.tls.subject_cn)

    def run(self, ctx):
        if hostname_matches(ctx.host, ctx.service.tls):
            return []
        return [CheckResult(
            self.meta.id, self.meta.title, self.meta.severity, self.meta.family,
            {"host": ctx.host, "san": list(ctx.service.tls.san)[:8],
             "subject_cn": ctx.service.tls.subject_cn},
            remediation=self.meta.remediation, references=list(self.meta.references),
        )]


@register
class LegacyProtocolCheck(Check):
    meta = CheckMeta(
        id="ORI-TLS-PROTOCOLO-LEGADO", title="Protocolo TLS legado habilitado",
        family="tls", severity=Severity.MEDIUM,
        description="Servidor aceita TLS 1.0 ou TLS 1.1, descontinuados pelo RFC 8996.",
        remediation="Desative TLS 1.0/1.1 e permita apenas TLS 1.2 e 1.3.",
        references=("https://www.rfc-editor.org/rfc/rfc8996",),
    )

    def applies(self, ctx):
        return _has_tls(ctx) and bool(ctx.service.tls.legacy_protocols)

    def run(self, ctx):
        return [CheckResult(
            self.meta.id, self.meta.title, self.meta.severity, self.meta.family,
            {"protocolos": list(ctx.service.tls.legacy_protocols)},
            remediation=self.meta.remediation, references=list(self.meta.references),
        )]