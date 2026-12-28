# ori_discover/netprobe.py
"""Primitivas de rede do ORI DISCOVER & DEPLOY (somente biblioteca padrão).

Aqui existem apenas sondas de leitura: ICMP echo, TCP connect, leitura de
banner, DNS reverso, DNS SRV e leitura da tabela ARP local. Nenhuma função
executa comandos em máquinas remotas.
"""
from __future__ import annotations

import os
import random
import re
import socket
import struct
import time

SERVICE_NAMES = {
    21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns", 80: "http", 88: "kerberos",
    110: "pop3", 135: "msrpc", 139: "netbios-ssn", 143: "imap", 161: "snmp", 389: "ldap",
    443: "https", 445: "smb", 514: "syslog", 548: "afp", 587: "smtp-submission",
    601: "syslog-tls", 636: "ldaps", 993: "imaps", 995: "pop3s", 1433: "sql-server",
    1521: "sql-net", 2049: "nfs", 3306: "mysql-protocol", 3389: "rdp", 5432: "postgres",
    5985: "winrm-http", 5986: "winrm-https", 6379: "kv-store", 8080: "http-alt",
    8443: "https-alt", 9100: "print",
}

BANNER_PORTS = frozenset({21, 22, 23, 25, 80, 88, 110, 143, 389, 443, 445, 636,
                          3306, 3389, 5432, 5985, 6379, 8080, 8443, 9100})
HTTP_PROBE_PORTS = frozenset({80, 443, 8000, 8080, 8443, 8888, 5000})
_NON_PRINTABLE = re.compile(r"[^\x20-\x7e]")


# --------------------------------------------------------------------------- #
# ICMP
# --------------------------------------------------------------------------- #
def _checksum(data: bytes) -> int:
    if len(data) % 2:
        data += b"\x00"
    total = 0
    for index in range(0, len(data), 2):
        total += (data[index] << 8) + data[index + 1]
    total = (total >> 16) + (total & 0xFFFF)
    total += total >> 16
    return (~total) & 0xFFFF


def icmp_echo(ip: str, timeout: float = 1.0, seq: int = 1) -> bool:
    """ICMP echo request. Usa socket de ping sem privilégio quando disponível."""
    payload = b"ORI-SIEM-DISCOVERY"
    raw = False
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_ICMP)
    except OSError:
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP)
            raw = True
        except OSError:
            return False
    ident = os.getpid() & 0xFFFF
    header = struct.pack("!BBHHH", 8, 0, 0, ident, seq)
    packet = struct.pack("!BBHHH", 8, 0, _checksum(header + payload), ident, seq) + payload
    try:
        deadline = time.monotonic() + float(timeout)
        sock.sendto(packet, (ip, 0))
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return False
            sock.settimeout(remaining)
            try:
                data, _ = sock.recvfrom(1024)
            except (socket.timeout, OSError):
                return False
            if not data:
                return False
            offset = (data[0] & 0x0F) * 4 if raw else 0
            icmp = data[offset:]
            if len(icmp) < 8 or icmp[0] != 0:
                continue
            reply_id, reply_seq = struct.unpack("!HH", icmp[4:8])
            if reply_seq != seq:
                continue
            if raw and reply_id != ident:
                continue
            return True
    except OSError:
        return False
    finally:
        try:
            sock.close()
        except OSError:
            pass


# --------------------------------------------------------------------------- #
# TCP / banner
# --------------------------------------------------------------------------- #
def tcp_connect(ip: str, port: int, timeout: float = 1.0) -> bool:
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.settimeout(float(timeout))
            return sock.connect_ex((ip, int(port))) == 0
    except OSError:
        return False


def sanitize_banner(raw: bytes, limit: int = 160) -> str:
    text = raw.decode("latin-1", errors="replace")
    text = _NON_PRINTABLE.sub(" ", text)
    text = re.sub(r"\s+", " ", text).strip()
    return text[:limit]


def grab_banner(ip: str, port: int, timeout: float = 1.5, max_bytes: int = 200) -> str:
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.settimeout(float(timeout))
            if sock.connect_ex((ip, int(port))) != 0:
                return ""
            if int(port) in HTTP_PROBE_PORTS:
                try:
                    sock.sendall(b"HEAD / HTTP/1.0\r\nHost: " + str(ip).encode("ascii") + b"\r\n\r\n")
                except OSError:
                    pass
            try:
                data = sock.recv(max_bytes)
            except (socket.timeout, OSError):
                return ""
    except OSError:
        return ""
    return sanitize_banner(data)


# --------------------------------------------------------------------------- #
# DNS reverso e ARP
# --------------------------------------------------------------------------- #
def reverse_dns(ip: str, timeout: float = 2.0) -> str:
    previous = socket.getdefaulttimeout()
    try:
        socket.setdefaulttimeout(float(timeout))
        name, _, _ = socket.gethostbyaddr(ip)
        return str(name).rstrip(".")
    except (socket.herror, socket.gaierror, OSError):
        return ""
    finally:
        socket.setdefaulttimeout(previous)


def arp_table(path: str = "/proc/net/arp") -> dict:
    table = {}
    try:
        with open(path, "r", encoding="ascii", errors="ignore") as fh:
            next(fh, None)
            for line in fh:
                parts = line.split()
                if len(parts) >= 4:
                    table[parts[0]] = parts[3].lower()
    except OSError:
        pass
    return table


def mac_for(ip: str) -> str:
    mac = arp_table().get(ip, "")
    if not mac or mac == "00:00:00:00:00:00":
        return ""
    return mac


# --------------------------------------------------------------------------- #
# DNS SRV (cliente mínimo UDP, suficiente para descoberta de diretório)
# --------------------------------------------------------------------------- #
def resolv_nameservers(path: str = "/etc/resolv.conf") -> list:
    servers = []
    try:
        with open(path, "r", encoding="ascii", errors="ignore") as fh:
            for line in fh:
                line = line.strip()
                if line.startswith("nameserver"):
                    parts = line.split()
                    if len(parts) > 1:
                        servers.append(parts[1])
    except OSError:
        pass
    return servers


def encode_dns_name(name: str) -> bytes:
    out = b""
    for label in str(name).rstrip(".").split("."):
        raw = label.encode("idna") if label else b""
        if len(raw) > 63:
            raise ValueError("rótulo DNS maior que 63 bytes")
        out += bytes([len(raw)]) + raw
    return out + b"\x00"


def parse_dns_name(msg: bytes, offset: int):
    """Lê um nome DNS (com compressão) e devolve (nome, próximo_offset)."""
    labels = []
    end = None
    jumped = False
    hops = 0
    while True:
        if offset >= len(msg):
            raise ValueError("nome DNS truncado")
        length = msg[offset]
        if length == 0:
            offset += 1
            if not jumped:
                end = offset
            break
        if length & 0xC0 == 0xC0:
            if offset + 1 >= len(msg):
                raise ValueError("ponteiro DNS truncado")
            pointer = ((length & 0x3F) << 8) | msg[offset + 1]
            if not jumped:
                end = offset + 2
            jumped = True
            hops += 1
            if hops > 32:
                raise ValueError("laço de compressão em nome DNS")
            offset = pointer
            continue
        offset += 1
        labels.append(msg[offset:offset + length].decode("latin-1"))
        offset += length
    return ".".join(labels), (end if jumped else offset)


def parse_srv_response(msg: bytes, qid: int) -> list:
    """Interpreta uma resposta DNS e devolve os registros SRV encontrados."""
    if len(msg) < 12:
        raise ValueError("resposta DNS muito curta")
    rid, flags, qdcount, ancount, _, _ = struct.unpack("!HHHHHH", msg[:12])
    if rid != qid:
        raise ValueError("id de resposta DNS divergente")
    if flags & 0x000F:
        return []
    offset = 12
    for _ in range(qdcount):
        _, offset = parse_dns_name(msg, offset)
        offset += 4
    records = []
    for _ in range(ancount):
        _, offset = parse_dns_name(msg, offset)
        if offset + 10 > len(msg):
            break
        rtype, _rclass, _ttl, rdlen = struct.unpack("!HHIH", msg[offset:offset + 10])
        offset += 10
        rdata_offset = offset
        if rtype == 33 and rdlen >= 6:
            priority, weight, port = struct.unpack("!HHH", msg[rdata_offset:rdata_offset + 6])
            target, _ = parse_dns_name(msg, rdata_offset + 6)
            records.append({"priority": priority, "weight": weight, "port": port, "target": target})
        offset = rdata_offset + rdlen
    return records


def dns_query_srv(name: str, timeout: float = 2.0, nameserver: str = None, port: int = 53) -> list:
    """Consulta registros SRV (tipo 33). Retorna lista vazia em caso de falha."""
    if not name:
        return []
    servers = [nameserver] if nameserver else resolv_nameservers()
    for server in servers:
        try:
            qid = random.randint(0, 0xFFFF)
            header = struct.pack("!HHHHHH", qid, 0x0100, 1, 0, 0, 0)
            question = encode_dns_name(name) + struct.pack("!HH", 33, 1)
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
                sock.settimeout(float(timeout))
                sock.sendto(header + question, (server, port))
                data, _ = sock.recvfrom(2048)
            return parse_srv_response(data, qid)
        except (OSError, ValueError):
            continue
    return []


# --------------------------------------------------------------------------- #
# Sonda real do sistema local
# --------------------------------------------------------------------------- #
class SystemProbe:
    """Sonda real usada em produção; em testes é substituída por um dublê."""

    LIVE_PORTS = (80, 443, 445, 22, 3389, 5985)

    def __init__(self, *, timeout: float = 1.0, banner_timeout: float = 1.5, dns_timeout: float = 2.0):
        self.timeout = float(timeout)
        self.banner_timeout = float(banner_timeout)
        self.dns_timeout = float(dns_timeout)

    def is_alive(self, ip: str):
        if icmp_echo(ip, self.timeout):
            return "icmp"
        for port in self.LIVE_PORTS:
            if tcp_connect(ip, port, self.timeout):
                return "tcp"
        return None

    def tcp_open(self, ip: str, port: int) -> bool:
        return tcp_connect(ip, int(port), self.timeout)

    def banner(self, ip: str, port: int) -> str:
        return grab_banner(ip, int(port), self.banner_timeout)

    def reverse_dns(self, ip: str) -> str:
        return reverse_dns(ip, self.dns_timeout)

    def mac(self, ip: str) -> str:
        return mac_for(ip)

    def srv_records(self, name: str) -> list:
        return dns_query_srv(name, timeout=self.dns_timeout)