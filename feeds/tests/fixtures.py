# tests/fixtures.py
"""Fixtures sintéticas por formato — nenhuma rede real."""
import json

from ori_feeds.catalog import FeedMeta


def feed(feed_id="t", fmt="text", parser=None, **kw):
    base = dict(
        feed_id=feed_id, name="Feed de Teste", org="Teste", country="XX",
        category="mixed", url="https://example.invalid/feed", fmt=fmt,
        parser=parser or {}, license="licença de teste", terms_url="",
        redistribute=True, reliability=4, priority=3, confidence=70,
        severity="", ttl_days=7, max_bytes=1024 * 1024, enabled=True,
        requires_key=False, auth_header="", mode="pull", notes="", verified=False,
    )
    base.update(kw)
    return FeedMeta(**base)


CISA_JSON = json.dumps({
    "title": "Known Exploited Vulnerabilities Catalog",
    "count": 3,
    "vulnerabilities": [
        {"cveID": "CVE-2021-44228", "vendorProject": "Apache", "product": "Log4j"},
        {"cveID": "CVE-2023-34362", "vendorProject": "Progress", "product": "MOVEit"},
        {"cveID": "", "vendorProject": "SemCVE"},
    ],
}).encode()

URLHAUS_CSV = (
    "# URLhaus recent\n"
    "id,dateadded,url,url_status,threat,tags\n"
    '1,2026-12-20 10:00:00,http://mal.example.com/a.exe,online,malware_download,"emotet,exe"\n'
    '2,2026-12-20 11:00:00,http://bad.example.net/payload.bin,online,malware_download,"qakbot"\n'
    '3,2026-12-20 12:00:00,,online,malware_download,"vazio"\n'
).encode()

TEXT_IPS = (
    "# Feodo Tracker blocklist\n"
    "\n"
    "45.155.205.233\n"
    "91.92.109.43  # comentário inline\n"
    "not-an-ip\n"
).encode()

MISP_JSON = json.dumps({"response": [{"Event": {
    "info": "Teste ORI", "Tag": [{"name": "osint"}],
    "Attribute": [
        {"type": "ip-dst", "value": "45.155.205.233", "to_ids": True, "timestamp": "1735000000"},
        {"type": "domain", "value": "Mal.Example.COM", "to_ids": True},
        {"type": "url", "value": "http://bad.example.com/x", "to_ids": True},
        {"type": "sha256", "value": "a" * 64, "to_ids": True},
        {"type": "ip-dst", "value": "1.2.3.4", "to_ids": False},
        {"type": "comment", "value": "texto qualquer", "to_ids": True},
    ],
}}]}).encode()

STIX_JSON = json.dumps({"type": "bundle", "objects": [
    {"type": "indicator", "pattern": "[ipv4-addr:value = '45.155.205.233']",
     "labels": ["malicious-activity"], "confidence": 85},
    {"type": "indicator", "pattern": "[domain-name:value = 'bad.example.com']",
     "labels": ["phishing"]},
    {"type": "indicator", "pattern": "[file:hashes.'SHA-256' = '" + "b" * 64 + "']",
     "labels": ["malware"]},
    {"type": "malware", "name": "sem pattern"},
]}).encode()