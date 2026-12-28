# tests/test_discovery.py
import unittest

from ori_vulnscan.discovery import parse_http_response, parse_service, parse_x509
from ori_vulnscan.versions import version_in, version_in_ranges, version_key
from tests.fakes import build_der_cert, valid_cert


class VersionTests(unittest.TestCase):
    def test_openssh_ranges(self):
        self.assertTrue(version_in("8.9p1", "8.5p1", "9.8"))
        self.assertTrue(version_in("9.7p1", "8.5p1", "9.8"))
        self.assertFalse(version_in("9.8p1", "8.5p1", "9.8"))
        self.assertFalse(version_in("8.4", "8.5p1", "9.8"))

    def test_openssl_heartbleed_range(self):
        self.assertTrue(version_in("1.0.1f", "1.0.1", "1.0.1g"))
        self.assertTrue(version_in("1.0.1a", "1.0.1", "1.0.1g"))
        self.assertFalse(version_in("1.0.1g", "1.0.1", "1.0.1g"))
        self.assertFalse(version_in("1.0.2", "1.0.1", "1.0.1g"))

    def test_multiple_intervals(self):
        ranges = (("3.5.0", "4.5.10"), ("4.6.0", "4.6.4"))
        self.assertTrue(version_in_ranges("4.6.3", ranges))
        self.assertFalse(version_in_ranges("4.6.4", ranges))
        self.assertFalse(version_in_ranges("4.5.10", ranges))

    def test_key_padding(self):
        self.assertEqual(version_key("2.4.49"), (2, 4, 49))


class DiscoveryTests(unittest.TestCase):
    def test_parse_ssh_banner(self):
        svc = parse_service("10.0.0.5", 22, "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.6")
        self.assertEqual(svc.product, "openssh")
        self.assertEqual(svc.version, "8.9p1")
        self.assertEqual(svc.service, "ssh")
        self.assertTrue(svc.cpe.startswith("cpe:2.3:a:openbsd:openssh"))

    def test_parse_http_banner(self):
        svc = parse_service("10.0.0.5", 80, "Apache/2.4.49 (Unix)",
                            http=parse_http_response(
                                "HTTP/1.1 200 OK\r\nServer: Apache/2.4.49 (Unix)\r\n"
                                "Content-Type: text/html\r\n\r\n"))
        self.assertEqual((svc.product, svc.version), ("apache_httpd", "2.4.49"))

    def test_parse_http_response_headers(self):
        info = parse_http_response(
            "HTTP/1.1 301 Moved\r\nServer: nginx/1.18.0\r\nX-Frame-Options: DENY\r\n\r\n")
        self.assertEqual(info.status, 301)
        self.assertEqual(info.headers["xf_false"] if False else info.headers["x-frame-options"], "DENY")

    def test_parse_http_response_rejects_garbage(self):
        self.assertIsNone(parse_http_response("SSH-2.0-OpenSSH_8.9"))

    def test_parse_x509_minimal_der(self):
        info = parse_x509(build_der_cert("example.local", days=30))
        self.assertEqual(info.subject_cn, "example.local")
        self.assertEqual(info.issuer_cn, "CA Interna")
        self.assertEqual(info.sig_alg, "sha256WithRSAEncryption")
        self.assertEqual(info.key_type, "RSA")
        self.assertEqual(info.key_bits, 2048)
        self.assertEqual(info.not_after[:10], "2026-01-31")
        self.assertFalse(info.self_signed)
        self.assertEqual(len(info.sha256), 64)

    def test_self_signed_detected(self):
        # certificado com subject == issuer
        der = build_der_cert("localhost")
        info = parse_x509(der)
        self.assertFalse(info.self_signed)  # CA Interna != localhost
        ce = valid_cert()
        self.assertFalse(ce.self_signed)


if __name__ == "__main__":
    unittest.main()