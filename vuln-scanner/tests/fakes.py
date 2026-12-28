# tests/fakes.py
"""Transporte falso e certificado DER sintetico: nenhum socket e aberto."""
from __future__ import annotations

import datetime as dt

from ori_vulnscan.discovery import Transport
from ori_vulnscan.models import HttpInfo, TlsInfo


class FakeTransport(Transport):
    def __init__(self, ports: dict):
        self.ports = ports  # {(host, port): dict(banner=, tls=, http=, legacy=, snmp=)}

    def connect(self, host, port, timeout):
        return (host, port) in self.ports

    def banner(self, host, port, timeout):
        return self.ports.get((host, port), {}).get("banner", "")

    def http_probe(self, host, port, timeout):
        return self.ports.get((host, port), {}).get("http")

    def tls_probe(self, host, port, timeout):
        return self.ports.get((host, port), {}).get("tls")

    def legacy_tls_protocols(self, host, port, timeout):
        return self.ports.get((host, port), {}).get("legacy", [])

    def snmp_probe(self, host, community, timeout):
        return self.ports.get((host, port if (port := 161) else 161), {}).get("snmp")


def expired_self_signed(host: str = "10.0.0.5") -> TlsInfo:
    past = dt.datetime(2020, 1, 1, tzinfo=dt.timezone.utc).isoformat(timespec="seconds")
    future = dt.datetime(2021, 1, 1, tzinfo=dt.timezone.utc).isoformat(timespec="seconds")
    return TlsInfo(subject_cn="localhost", issuer_cn="localhost",
                   not_before=past, not_after=future, sig_alg="sha256WithRSAEncryption",
                   key_type="RSA", key_bits=2048, san=[host], self_signed=True,
                   protocols=["TLSv1.3"])


def valid_cert(host: str = "10.0.0.5") -> TlsInfo:
    return TlsInfo(
        subject_cn=host, issuer_cn="CA Interna",
        not_before="2026-01-01T00:00:00+00:00", not_after="2027-06-01T00:00:00+00:00",
        sig_alg="sha256WithRSAEncryption", key_type="RSA", key_bits=4096,
        san=[host], self_signed=False, protocols=["TLSv1.3"])


def http(server: str = "Apache", extra: dict | None = None) -> HttpInfo:
    headers = {"content-type": "text/html"}
    headers.update(extra or {})
    return HttpInfo(status=200, server=server, headers=headers)


# ------------------------------------------------------------- DER sintetico
def _tlv(tag: int, payload: bytes) -> bytes:
    size = len(payload)
    if size < 0x80:
        return bytes([tag, size]) + payload
    body = size.to_bytes((size.bit_length() + 7) // 8, "big")
    return bytes([tag, 0x80 | len(body)]) + body + payload


def _seq(*items: bytes) -> bytes:
    return _tlv(0x30, b"".join(items))


def _name(cn: str) -> bytes:
    oid = b"\x06\x03\x55\x04\x03"          # 2.5.4.3 commonName
    value = _tlv(0x0C, cn.encode("utf-8"))
    return _seq(_tlv(0x31, _seq(oid, value)))


def build_der_cert(cn: str = "example.local", days: int = 30) -> bytes:
    """Monta um Certificate DER minimo, suficiente para parse_x509."""
    now = dt.datetime(2026, 1, 1, tzinfo=dt.timezone.utc)
    not_before = now.strftime("%y%m%d%H%M%SZ").encode()
    not_after = (now + dt.timedelta(days=days)).strftime("%y%m%d%H%M%SZ").encode()
    validity = _seq(_tlv(0x17, not_before), _tlv(0x17, not_after))
    rsa_oid = b"\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x01\x01"
    sha256_rsa = b"\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x01\x0b"
    modulus = int("c" * 512, 16)  # 2048 bits
    rsa_key = _seq(_tlv(0x02, modulus.to_bytes(256, "big")), _tlv(0x02, b"\x01\x00\x01"))
    spki = _seq(_seq(rsa_oid, b"\x05\x00"), _tlv(0x03, b"\x00" + rsa_key))
    tbs = _seq(
        _tlv(0xA0, _tlv(0x02, b"\x02")),      # version v3
        _tlv(0x02, b"\x01"),                  # serialNumber
        _seq(sha256_rsa, b"\x05\x00"),        # signature
        _name("CA Interna"),                  # issuer
        validity,
        _name(cn),                            # subject
        spki,
    )
    return _seq(tbs, _seq(sha256_rsa, b"\x05\x00"), _tlv(0x03, b"\x00\x00"))