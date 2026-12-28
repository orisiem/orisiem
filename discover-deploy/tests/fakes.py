# tests/fakes.py
"""Dublês e fábricas de teste."""
from __future__ import annotations

import hashlib
import json
import os

from ori_discover.config import DiscoveryConfig
from ori_discover.ratelimit import RateLimiter
from ori_discover.signing import artifact_filename, sign_manifest


class FakeProbe:
    """Sonda simulada: nenhuma chamada de rede é feita."""

    def __init__(self, alive=None, ports=None, banners=None, hostnames=None, macs=None, srv=None):
        self.alive_map = dict(alive or {})
        self.port_map = {ip: set(values) for ip, values in (ports or {}).items()}
        self.banners = dict(banners or {})
        self.hostnames = dict(hostnames or {})
        self.macs = dict(macs or {})
        self.srv = dict(srv or {})
        self.calls = []

    def is_alive(self, ip):
        self.calls.append(("is_alive", ip))
        return self.alive_map.get(ip)

    def tcp_open(self, ip, port):
        self.calls.append(("tcp_open", ip, port))
        return port in self.port_map.get(ip, set())

    def banner(self, ip, port):
        self.calls.append(("banner", ip, port))
        return self.banners.get((ip, port), "")

    def reverse_dns(self, ip):
        self.calls.append(("reverse_dns", ip))
        return self.hostnames.get(ip, "")

    def mac(self, ip):
        self.calls.append(("mac", ip))
        return self.macs.get(ip, "")

    def srv_records(self, name):
        self.calls.append(("srv", name))
        return self.srv.get(name, [])

    def probed_ips(self):
        kinds = ("is_alive", "tcp_open", "banner", "reverse_dns", "mac")
        return {call[1] for call in self.calls if call[0] in kinds}


def fast_limiters():
    return (RateLimiter(1e9, sleep=lambda seconds: 0.0, now=lambda: 0.0),
            RateLimiter(1e9, sleep=lambda seconds: 0.0, now=lambda: 0.0))


def make_config(tmpdir, networks=("10.10.0.0/29",), **overrides) -> DiscoveryConfig:
    data = {
        "tenant_id": "tenant-teste",
        "allowed_networks": list(networks),
        "ports": [22, 80, 161, 389, 445, 3389, 5985],
        "max_hosts": 64,
        "inventory_path": os.path.join(tmpdir, "inventory.db"),
        "audit_path": os.path.join(tmpdir, "audit.jsonl"),
        "installer_dir": os.path.join(tmpdir, "installers"),
        "known_hosts": os.path.join(tmpdir, "known_hosts"),
        "rate": {"hosts_per_second": 1000, "connections_per_second": 1000,
                 "timeout_s": 0.5, "banner_timeout_s": 0.5},
    }
    data.update(overrides)
    return DiscoveryConfig.from_dict(data)


def write_signed_manifest(installer_dir, key, version="2.15.0",
                          channels=("linux-x86_64", "windows-x64")) -> dict:
    digests = {}
    for channel in channels:
        path = os.path.join(installer_dir, channel, artifact_filename(version, channel))
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "wb") as fh:
            fh.write(f"artefato-simulado-{channel}-{version}".encode("utf-8"))
        digests[channel] = hashlib.sha256(open(path, "rb").read()).hexdigest()
    signed_at = "2026-12-27T00:00:00Z"
    signature = sign_manifest(key, version, digests, signed_at)
    os.makedirs(installer_dir, exist_ok=True)
    with open(os.path.join(installer_dir, "manifest.json"), "w", encoding="utf-8") as fh:
        json.dump({"version": version, "digests": digests, "signed_at": signed_at,
                   "signature": signature}, fh)
    return digests