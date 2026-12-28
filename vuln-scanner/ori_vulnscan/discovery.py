"""Descoberta de servicos, banner, HTTP e TLS — sem dependencias externas."""
from __future__ import annotations

import dataclasses as dc
import datetime as dt
import hashlib
import re
import socket
import ssl

from .models import HttpInfo, ServiceInfo, TlsInfo, UTC, iso


class TransportError(Exception):
    pass


class Transport:
    """Interface de transporte.

    `SocketTransport` fala com a rede real; `FakeTransport` (tests/fakes.py)
    permite testar o motor inteiro sem abrir um socket.
    """

    def connect(self, host: str, port: int, timeout: float) -> bool:
        raise NotImplementedError

    def banner(self, host: str, port: int, timeout: float) -> str:
        raise NotImplementedError

    def http_probe(self, host: str, port: int, timeout: float) -> HttpInfo | None:
        raise NotImplementedError

    def tls_probe(self, host: str, port: int, timeout: float) -> TlsInfo | None:
        raise NotImplementedError

    def legacy_tls_protocols(self, host: str, port: int, timeout: float) -> list:
        raise NotImplementedError

    def snmp_probe(self, host: str, community: str, timeout: float) -> str | None:
        raise NotImplementedError


HTTP_REQUEST = (
    "HEAD / HTTP/1.0\r\n"
    "Host: {host}\r\n"
    "User-Agent: ORI-VULNSCANNER/1.0\r\n"
    "Accept: */*\r\n"
    "Connection: close\r\n\r\n"
)


class SocketTransport(Transport):
    """Transporte real. Somente operacoes de leitura (connect, recv, HEAD, handshake)."""

    def connect(self, host, port, timeout):
        try:
            with socket.create_connection((host, port), timeout=timeout):
                return True
        except (OSError, socket.timeout):
            return False

    def banner(self, host, port, timeout):
        try:
            with socket.create_connection((host, port), timeout=timeout) as sock:
                sock.settimeout(timeout)
                data = sock.recv(1024)
                return data.decode("latin-1", "replace")
        except (OSError, socket.timeout):
            return ""

    def http_probe(self, host, port, timeout):
        payload = HTTP_REQUEST.format(host=host).encode("ascii", "replace")
        try:
            with socket.create_connection((host, port), timeout=timeout) as sock:
                sock.settimeout(timeout)
                sock.sendall(payload)
                buf = b""
                while len(buf) < 8192:
                    chunk = sock.recv(4096)
                    if not chunk:
                        break
                    buf += chunk
        except (OSError, socket.timeout):
            return None
        return parse_http_response(buf.decode("latin-1", "replace"))

    def tls_probe(self, host, port, timeout):
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        try:
            with socket.create_connection((host, port), timeout=timeout) as sock:
                with ctx.wrap_socket(sock, server_hostname=host) as tls:
                    der = tls.getpeercert(binary_form=True)
                    negotiated = tls.version() or ""
        except (OSError, ssl.SSLError, socket.timeout, ValueError):
            return None
        if not der:
            return None
        info = parse_x509(der)
        info.protocols = [negotiated] if negotiated else []
        return info

    def legacy_tls_protocols(self, host, port, timeout):
        found = []
        for name, version in (("TLSv1", ssl.TLSVersion.TLSv1),
                              ("TLSv1.1", ssl.TLSVersion.TLSv1_1)):
            try:
                ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
                ctx.check_hostname = False
                ctx.verify_mode = ssl.CERT_NONE
                ctx.minimum_version = version
                ctx.maximum_version = version
                with socket.create_connection((host, port), timeout=timeout) as sock:
                    with ctx.wrap_socket(sock, server_hostname=host):
                        found.append(name)
            except (ValueError, ssl.SSLError, OSError, socket.timeout):
                continue
        return found

    def snmp_probe(self, host, community, timeout):
        """GET SNMPv1 de sysDescr.0 (1.3.6.1.2.1.1.1.0) — somente leitura."""
        oid = bytes([0x2B, 0x06, 0x01, 0x02, 0x01, 0x01, 0x01, 0x00])
        pdu = (b"\xa0" + _der_len(6 + len(oid) + 6) +
               b"\x02\x01\x01" + b"\x02\x01\x00" + b"\x02\x01\x00" +
               b"\x30" + _der_len(len(oid) + 2) + b"\x06" + _der_len(len(oid)) + oid +
               b"\x05\x00")
        body = b"\x02\x01\x00" + b"\x04" + _der_len(len(community)) + community.encode() + pdu
        packet = b"\x30" + _der_len(len(body)) + body
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
                sock.settimeout(timeout)
                sock.sendto(packet, (host, 161))
                data, _ = sock.recvfrom(2048)
        except (OSError, socket.timeout):
            return None
        text = data.decode("latin-1", "replace")
        printable = "".join(c if c.isprintable() else " " for c in text)
        return printable.strip()[:200] or None


def _der_len(n: int) -> bytes:
    if n < 0x80:
        return bytes([n])
    body = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(body)]) + body


# ------------------------------------------------------------------ HTTP
def parse_http_response(text: str) -> HttpInfo | None:
    lines = text.split("\r\n")
    if not lines or not lines[0].startswith("HTTP/"):
        return None
    parts = lines[0].split()
    status = int(parts[1]) if len(parts) > 1 and parts[1].isdigit() else 0
    headers: dict = {}
    for line in lines[1:]:
        if not line.strip():
            break
        name, _, value = line.partition(":")
        if name:
            headers[name.strip().lower()] = value.strip()
    return HttpInfo(status=status, server=headers.get("server", ""), headers=headers)


# --------------------------------------------------------------- X.509 DER
OID_LABELS = {
    "2.5.4.3": "CN", "2.5.4.6": "C", "2.5.4.7": "L", "2.5.4.8": "ST",
    "2.5.4.10": "O", "2.5.4.11": "OU", "2.5.4.5": "serialNumber",
}

SIG_ALGS = {
    "1.2.840.113549.1.1.4": "md5WithRSAEncryption",
    "1.2.840.113549.1.1.5": "sha1WithRSAEncryption",
    "1.2.840.113549.1.1.11": "sha256WithRSAEncryption",
    "1.2.840.113549.1.1.12": "sha384WithRSAEncryption",
    "1.2.840.113549.1.1.13": "sha512WithRSAEncryption",
    "1.2.840.10045.4.1": "ecdsa-with-SHA1",
    "1.2.840.10045.4.3.2": "ecdsa-with-SHA256",
    "1.2.840.10045.4.3.3": "ecdsa-with-SHA384",
    "1.2.840.10045.4.3.4": "ecdsa-with-SHA512",
}

KEY_ALGS = {
    "1.2.840.113549.1.1.1": "RSA",
    "1.2.840.10045.2.1": "EC",
    "1.2.840.113549.1.1.10": "RSA-PSS",
}

OID_SAN = "2.5.29.17"


def _tlv(data: bytes, pos: int) -> tuple[int, bytes, int]:
    tag = data[pos]
    pos += 1
    length = data[pos]
    pos += 1
    if length & 0x80:
        size = length & 0x7F
        length = int.from_bytes(data[pos:pos + size], "big")
        pos += size
    return tag, data[pos:pos + length], pos + length


def _children(data: bytes) -> list:
    out = []
    pos = 0
    while pos < len(data):
        tag, value, pos = _tlv(data, pos)
        out.append((tag, value))
    return out


def _oid(value: bytes) -> str:
    if not value:
        return ""
    parts = [value[0] // 40, value[0] % 40]
    acc = 0
    for byte in value[1:]:
        acc = (acc << 7) | (byte & 0x7F)
        if not byte & 0x80:
            parts.append(acc)
            acc = 0
    return ".".join(str(p) for p in parts)


def _name(raw: bytes) -> dict:
    out: dict = {}
    for _, rdn in _children(raw):
        for _, atv in _children(rdn):
            fields = _children(atv)
            if len(fields) < 2:
                continue
            label = OID_LABELS.get(_oid(fields[0][1]), _oid(fields[0][1]))
            value = fields[1][1].decode("utf-8", "replace")
            out.setdefault(label, []).append(value)
    return out


def _time_value(tag: int, raw: bytes) -> dt.datetime:
    text = raw.decode("ascii", "replace")
    if tag == 0x17:  # UTCTime
        year = int(text[0:2])
        year = 2000 + year if year < 50 else 1900 + year
        rest = text[2:]
    else:            # GeneralizedTime
        year = int(text[0:4])
        rest = text[4:]
    month, day = int(rest[0:2]), int(rest[2:4])
    hour, minute = int(rest[4:6]), int(rest[6:8])
    second = int(rest[8:10]) if len(rest) >= 10 and rest[8:10].isdigit() else 0
    return dt.datetime(year, month, day, hour, minute, second, tzinfo=UTC)


def parse_x509(der: bytes) -> TlsInfo:
    """Parser X.509 minimo e original (somente campos usados na analise).

    Estrutura do TBSCertificate (RFC 5280):
      [0] version (opcional) | serialNumber | signature | issuer |
      validity | subject | subjectPublicKeyInfo | [3] extensions (opcional)

    Apos descartar o campo opcional de versao, a posicao 0 e serialNumber e
    a posicao 1 e signature: por isso issuer=2, validity=3, subject=4,
    spki=5 e extensoes (quando presente)=6.
    """
    info = TlsInfo(sha256=hashlib.sha256(der).hexdigest())
    _, cert, _ = _tlv(der, 0)
    cert_parts = _children(cert)
    tbs = cert_parts[0][1]
    if len(cert_parts) > 1:
        alg_parts = _children(cert_parts[1][1])
        if alg_parts:
            info.sig_alg = SIG_ALGS.get(_oid(alg_parts[0][1]), _oid(alg_parts[0][1]))

    fields = _children(tbs)
    has_version = bool(fields) and fields[0][0] == 0xA0
    index = 1 if has_version else 0

    def field(offset: int):
        pos = index + offset
        return fields[pos][1] if pos < len(fields) else b""

    issuer = _name(field(2))
    validity = _children(field(3))
    subject = _name(field(4))
    spki = _children(field(5))
    tail = fields[index + 6:]

    if len(validity) >= 2:
        info.not_before = iso(_time_value(*validity[0]))
        info.not_after = iso(_time_value(*validity[1]))
    info.issuer_cn = (issuer.get("CN") or [""])[0]
    info.subject_cn = (subject.get("CN") or [""])[0]
    info.self_signed = bool(info.subject_cn) and info.subject_cn == info.issuer_cn and issuer == subject

    if spki:
        alg_parts = _children(spki[0][1])
        alg_oid = _oid(alg_parts[0][1]) if alg_parts else ""
        info.key_type = KEY_ALGS.get(alg_oid, alg_oid)
        if len(spki) > 1:
            key_bytes = spki[1][1][1:]  # descarta bits nao usados
            if info.key_type == "RSA":
                # key_bytes e a SEQUENCE RSAPublicKey: desembrulhar antes
                # de ler (modulus, exponente). Correcao da Cyber 2026-12-27.
                seq = _children(key_bytes)
                parts = _children(seq[0][1]) if seq and seq[0][0] == 0x30 else seq
                if parts:
                    info.key_bits = int.from_bytes(parts[0][1], "big").bit_length()
            elif key_bytes:
                info.key_bits = len(key_bytes) * 8

    for tag, value in tail:
        if tag != 0xA3:
            continue
        wrapped = _children(value)
        if not wrapped:
            continue
        for _, extension in _children(wrapped[0][1]):
            ext_fields = _children(extension)
            if not ext_fields:
                continue
            if _oid(ext_fields[0][1]) != OID_SAN:
                continue
            octet = ext_fields[-1][1]
            seq_parts = _children(octet)
            if not seq_parts:
                continue
            for gtag, gvalue in _children(seq_parts[0][1]):
                if gtag == 0x82:
                    info.san.append(gvalue.decode("ascii", "replace"))
                elif gtag == 0x87 and len(gvalue) in (4, 16):
                    info.san.append(socket.inet_ntop(
                        socket.AF_INET if len(gvalue) == 4 else socket.AF_INET6, gvalue))
    return info


# ------------------------------------------------- descoberta / fingerprint
PRODUCT_PATTERNS = [
    (r"Apache/(\d+(?:\.\d+)*)", "apache_httpd", "apache"),
    (r"nginx/(\d+(?:\.\d+)*)", "nginx", "nginx"),
    (r"Microsoft-IIS/(\d+(?:\.\d+)*)", "microsoft_iis", "microsoft"),
    (r"OpenSSH_(\d+(?:\.\d+)?p\d+|\d+(?:\.\d+)*)", "openssh", "openbsd"),
    (r"vsftpd (\d+(?:\.\d+)*)", "vsftpd", "vsftpd"),
    (r"ProFTPD (\d+(?:\.\d+)*)", "proftpd", "proftpd"),
    (r"Samba (\d+(?:\.\d+)*)", "samba", "samba"),
    (r"OpenSSL/(\d+(?:\.\d+)*[a-z]?)", "openssl", "openssl"),
    (r"PHP/(\d+(?:\.\d+)*)", "php", "php"),
    (r"PostgreSQL (\d+(?:\.\d+)*)", "postgresql", "postgresql"),
    (r"MySQL (\d+(?:\.\d+)*)", "mysql", "oracle"),
    (r"Tomcat/(\d+(?:\.\d+)*)", "tomcat", "apache"),
    (r"\bUbuntu\b", "ubuntu", "canonical"),
    (r"\bDebian\b", "debian", "debian"),
    (r"\bCentOS\b", "centos", "centos"),
]

PORT_SERVICE = {
    21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "domain", 80: "http",
    110: "pop3", 143: "imap", 389: "ldap", 443: "https", 445: "smb",
    465: "smtps", 587: "smtp-submission", 636: "ldaps", 993: "imaps",
    995: "pop3s", 1433: "mssql", 1521: "oracle", 2049: "nfs", 2375: "docker",
    2376: "docker-tls", 3306: "mysql", 3389: "rdp", 5432: "postgresql",
    5900: "vnc", 6379: "redis", 8009: "ajp", 8080: "http-alt", 8443: "https-alt",
    9200: "elasticsearch", 11211: "memcached", 27017: "mongodb",
}

TLS_PORTS = {443, 465, 636, 993, 995, 8443}
HTTP_PORTS = {80, 8000, 8080, 8888, 3000, 9200} | TLS_PORTS


def parse_service(host: str, port: int, banner: str = "",
                  tls: TlsInfo | None = None,
                  http: HttpInfo | None = None) -> ServiceInfo:
    text = banner or ""
    if http is not None and http.server:
        text = f"{text} {http.server}".strip()
    product = version = vendor = ""
    for pattern, prod, vend in PRODUCT_PATTERNS:
        match = re.search(pattern, text, re.IGNORECASE)
        if match:
            product, vendor = prod, vend
            version = (match.group(1) or "") if match.groups() else ""
            break
    service = PORT_SERVICE.get(port, "unknown")
    if http is not None and service == "unknown":
        service = "http"
    if tls is not None and service == "unknown":
        service = "tls"
    cpe = ""
    if product and version:
        cpe = f"cpe:2.3:a:{vendor}:{product}:{version}:*:*:*:*:*:*:*"
    return ServiceInfo(
        host=host, port=port, service=service, product=product, version=version,
        cpe=cpe, banner=text[:512].strip(), tls=tls, http=http,
    )