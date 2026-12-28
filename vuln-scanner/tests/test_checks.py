# tests/test_checks.py
import datetime as dt
import unittest

from ori_vulnscan.checks import CheckContext, all_checks
from ori_vulnscan.models import (Policy, ServiceInfo, Severity, Target, UTC)
from tests.fakes import expired_self_signed, http, valid_cert

NOW = dt.datetime(2026, 12, 27, 12, 0, tzinfo=UTC)
FUTURE = dt.datetime(2026, 12, 27, 12, 0, tzinfo=UTC)


def context(service, host="10.0.0.5", port=443, policy=None, target=None):
    return CheckContext(
        host=host, port=port, service=service, transport=object(),
        policy=policy or Policy(id="p", tenant_id="t", authorized_networks=["10.0.0.0/24"]),
        target=target or Target(id="t", tenant_id="t", value=host, authorized=True,
                                authorization_ref="CHG-1"),
        now=NOW)


def run_checks(ctx, ids):
    out = []
    for check in all_checks():
        if check.meta.id in ids and check.applies(ctx):
            out.extend(check.run(ctx))
    return out


class TlsCheckTests(unittest.TestCase):
    def test_expired_and_self_signed(self):
        svc = ServiceInfo(host="10.0.0.5", port=443, service="https", tls=expired_self_signed())
        ids = {"ORI-TLS-CERT-EXPIRADO", "ORI-TLS-CERT-AUTOASSINADO",
               "ORI-TLS-CERT-EXPIRANDO", "ORI-TLS-CERT-HOSTNAME"}
        found = {r.check_id for r in run_checks(context(svc), ids)}
        self.assertIn("ORI-TLS-CERT-EXPIRADO", found)
        self.assertIn("ORI-TLS-CERT-AUTOASSINADO", found)
        self.assertNotIn("ORI-TLS-CERT-EXPIRANDO", found)

    def test_valid_cert_no_findings(self):
        svc = ServiceInfo(host="10.0.0.5", port=443, service="https", tls=valid_cert())
        ids = {"ORI-TLS-CERT-EXPIRADO", "ORI-TLS-CERT-AUTOASSINADO",
               "ORI-TLS-CERT-HOSTNAME", "ORI-TLS-CERT-ASSINATURA-FRACA",
               "ORI-TLS-CERT-CHAVE-FRACA", "ORI-TLS-PROTOCOLO-LEGADO"}
        self.assertEqual(run_checks(context(svc), ids), [])

    def test_hostname_mismatch(self):
        svc = ServiceInfo(host="10.0.0.5", port=443, service="https",
                          tls=valid_cert("outro.host"))
        found = run_checks(context(svc, host="10.0.0.5"), {"ORI-TLS-CERT-HOSTNAME"})
        self.assertEqual(len(found), 1)

    def test_legacy_protocol(self):
        cert = valid_cert()
        cert.legacy_protocols = ["TLSv1", "TLSv1.1"]
        svc = ServiceInfo(host="10.0.0.5", port=443, service="https", tls=cert)
        found = run_checks(context(svc), {"ORI-TLS-PROTOCOLO-LEGADO"})
        self.assertEqual(found[0].evidence["protocolos"], ["TLSv1", "TLSv1.1"])


class VersionAndEolTests(unittest.TestCase):
    def test_apache_2449_match(self):
        svc = ServiceInfo(host="10.0.0.5", port=80, service="http",
                          product="apache_httpd", version="2.4.49", banner="Apache/2.4.49")
        found = run_checks(context(svc, port=80), {"ORI-VER-VERSAO-VULNERAVEL"})
        self.assertEqual([r.cves[0] for r in found], ["CVE-2021-41773"])

    def test_openssh_regresshion(self):
        svc = ServiceInfo(host="10.0.0.5", port=22, service="ssh",
                          product="openssh", version="8.9p1")
        found = run_checks(context(svc, port=22), {"ORI-VER-VERSAO-VULNERAVEL"})
        self.assertIn("CVE-2024-6387", found[0].cves)

    def test_safe_version_has_no_hit(self):
        svc = ServiceInfo(host="10.0.0.5", port=22, service="ssh",
                          product="openssh", version="9.8p1")
        self.assertEqual(run_checks(context(svc, port=22), {"ORI-VER-VERSAO-VULNERAVEL"}), [])

    def test_eol_php(self):
        svc = ServiceInfo(host="10.0.0.5", port=80, service="http",
                          product="php", version="7.4.33")
        found = run_checks(context(svc, port=80), {"ORI-CFG-EOL"})
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0].evidence["ciclo"], "7.4")
        self.assertEqual(found[0].severity, Severity.MEDIUM)

    def test_eol_recent_cycle_ignored(self):
        svc = ServiceInfo(host="10.0.0.5", port=80, service="http",
                          product="postgresql", version="14.5")
        self.assertEqual(run_checks(context(svc, port=5432), {"ORI-CFG-EOL"}), [])


class ConfigCheckTests(unittest.TestCase):
    def test_missing_headers(self):
        svc = ServiceInfo(host="10.0.0.5", port=80, service="http", http=http("nginx/1.18.0"))
        found = run_checks(context(svc, port=80), {"ORI-CFG-HTTP-CABECALHOS"})
        self.assertEqual(len(found), 1)
        self.assertIn("content-security-policy", found[0].evidence["faltando"])

    def test_banner_disclosure(self):
        svc = ServiceInfo(host="10.0.0.5", port=80, service="http", http=http("nginx/1.18.0"))
        found = run_checks(context(svc, port=80), {"ORI-CFG-HTTP-BANNER"})
        self.assertEqual(found[0].evidence["server"], "nginx/1.18.0")

    def test_telnet_exposed(self):
        svc = ServiceInfo(host="10.0.0.5", port=23, service="telnet")
        found = run_checks(context(svc, port=23), {"ORI-CFG-PORTA-EXPOSTA"})
        self.assertEqual(found[0].severity, Severity.HIGH)

    def test_no_destructive_check_registered(self):
        self.assertEqual([c.meta.id for c in all_checks() if c.meta.destructive], [])


if __name__ == "__main__":
    unittest.main()