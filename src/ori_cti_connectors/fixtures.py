"""Fixtures/mock payloads inventados, sem chave e sem dado real.

Cada payload imita a *forma* pública da resposta do provedor (campos
que o parser consome), mas todo valor é fictício e seguro:

- IPs só das faixas de documentação RFC 5737 (192.0.2.0/24,
  198.51.100.0/24, 203.0.113.0/24) e IPv6 de documentação RFC 3849;
- domínios/URLs só em ``.invalid`` (RFC 2606, nunca resolve);
- hashes são o SHA-256/MD5/SHA-1 da string vazia e variantes
  sintéticas — não identificam malware nenhum.

As datas são geradas em relação a ``now`` para a fixture não
"expirar" com o tempo; passe um relógio fixo em teste para saída
determinística. Há duplicatas propositalmente plantadas entre
provedores (mesmo IP/domínio/URL) para exercitar dedupe/confiança,
um item inválido, um IP em allowlist (AbuseIPDB), uma URL offline
(URLhaus) e um indicador revogado (OpenCTI).
"""
from __future__ import annotations

import copy
from datetime import datetime, timedelta, timezone
from typing import Any, Callable

SHA256_EMPTY = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
SHA1_EMPTY = "da39a3ee5e6b4b0d3255bfef95601890afd80709"
MD5_EMPTY = "d41d8cd98f00b204e9800998ecf8427e"
SHA256_SYNTHETIC = "a" * 64  # sintético, só para forma/tamanho


def _iso(dt: datetime) -> str:
    """Formata a data em ISO-8601 UTC com sufixo Z."""
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _stamp(dt: datetime) -> str:
    """Formato ``AAAA-MM-DD HH:MM:SS UTC`` usado por abuse.ch."""
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")


def misp_payload(now: datetime) -> dict[str, Any]:
    """Fixture MISP sintética (com inválido e tipo fora de escopo)."""
    recent = now - timedelta(days=1)
    return {"response": {"Attribute": [
        {"uuid": "mock-misp-attr-1", "type": "ip-dst", "value": "203.0.113.10",
         "category": "Network activity", "to_ids": True,
         "timestamp": str(int(recent.timestamp())),
         "Tag": [{"name": "mock:c2"}, {"name": "tlp:amber"}]},
        {"uuid": "mock-misp-attr-2", "type": "domain",
         "value": "EVIL.example.invalid.", "category": "Network activity",
         "to_ids": True, "timestamp": _iso(recent),
         "Tag": [{"name": "mock:phishing"}]},
        {"uuid": "mock-misp-attr-3", "type": "sha256", "value": SHA256_EMPTY.upper(),
         "category": "Payload delivery", "to_ids": False,
         "timestamp": _iso(recent), "Tag": []},
        {"uuid": "mock-misp-attr-4", "type": "ip-dst", "value": "999.0.0.1",
         "category": "Network activity", "to_ids": True,
         "timestamp": _iso(recent), "Tag": []},  # inválido -> quarentena
        {"uuid": "mock-misp-attr-5", "type": "comment", "value": "nota livre",
         "category": "Other", "to_ids": False, "timestamp": _iso(recent)},
    ]}}


def opencti_payload(now: datetime) -> dict[str, Any]:
    """Fixture OpenCTI sintética (pattern STIX, IN e revogado)."""
    recent = now - timedelta(days=2)
    return {"data": {"indicators": {"edges": [
        {"node": {"id": "indicator--mock-opencti-1", "name": "mock c2 ip",
                  "pattern": "[ipv4-addr:value = '203.0.113.10']",
                  "pattern_type": "stix", "confidence": 80,
                  "valid_from": _iso(recent),
                  "valid_until": _iso(now + timedelta(days=20)),
                  "created_at": _iso(recent), "updated_at": _iso(recent),
                  "revoked": False, "objectLabel": [{"value": "mock-c2"}]}},
        {"node": {"id": "indicator--mock-opencti-2", "name": "mock domains",
                  "pattern": "[domain-name:value IN ('evil.example.invalid',"
                             " 'drop.example.invalid')]",
                  "pattern_type": "stix", "confidence": 70,
                  "valid_from": _iso(recent), "valid_until": None,
                  "created_at": _iso(recent), "updated_at": _iso(recent),
                  "revoked": False, "objectLabel": []}},
        {"node": {"id": "indicator--mock-opencti-3", "name": "mock revoked",
                  "pattern": "[url:value = 'https://old.example.invalid/x']",
                  "pattern_type": "stix", "confidence": 90,
                  "valid_from": _iso(recent), "valid_until": None,
                  "created_at": _iso(recent), "updated_at": _iso(recent),
                  "revoked": True, "objectLabel": []}},
    ]}}}


def otx_payload(now: datetime) -> dict[str, Any]:
    """Fixture OTX sintética (pulse com CVE fora de escopo)."""
    recent = now - timedelta(days=3)
    return {"count": 1, "next": None, "results": [
        {"id": "mock-otx-pulse-1", "name": "Mock pulse (fictício)",
         "created": _iso(recent), "modified": _iso(recent),
         "tags": ["mock", "c2"], "TLP": "white",
         "indicators": [
             {"type": "IPv4", "indicator": "198.51.100.23",
              "created": _iso(recent), "title": "mock scanner"},
             {"type": "URL", "indicator": "hxxp://evil[.]example[.]invalid/payload",
              "created": _iso(recent)},
             {"type": "FileHash-SHA256", "indicator": SHA256_SYNTHETIC,
              "created": _iso(recent)},
             {"type": "CVE", "indicator": "CVE-0000-0000",
              "created": _iso(recent)},  # fora de escopo -> skipped
         ]},
    ]}


def abuseipdb_payload(now: datetime) -> dict[str, Any]:
    """Fixture AbuseIPDB sintética (com IP em allowlist)."""
    recent = now - timedelta(hours=6)
    return {"data": [
        {"ipAddress": "203.0.113.10", "isPublic": True, "ipVersion": 4,
         "isWhitelisted": False, "abuseConfidenceScore": 92,
         "countryCode": "ZZ", "usageType": "Data Center/Web Hosting/Transit",
         "domain": "example.invalid", "totalReports": 17,
         "numDistinctUsers": 5, "lastReportedAt": _iso(recent)},
        {"ipAddress": "192.0.2.200", "isPublic": True, "ipVersion": 4,
         "isWhitelisted": True, "abuseConfidenceScore": 0,
         "countryCode": "ZZ", "totalReports": 0, "numDistinctUsers": 0,
         "lastReportedAt": None},  # allowlist -> skipped
        {"ipAddress": "198.51.100.99", "isPublic": True, "ipVersion": 4,
         "isWhitelisted": False, "abuseConfidenceScore": 35,
         "countryCode": "ZZ", "totalReports": 2, "numDistinctUsers": 1,
         "lastReportedAt": _iso(recent)},
    ]}


def urlhaus_payload(now: datetime) -> dict[str, Any]:
    """Fixture URLhaus sintética (URL online e offline)."""
    recent = now - timedelta(hours=12)
    return {"query_status": "ok", "urls": [
        {"id": "mock-urlhaus-1", "url": "http://evil.example.invalid/payload",
         "url_status": "online", "date_added": _stamp(recent),
         "threat": "malware_download", "tags": ["mock", "elf"],
         "reporter": "mock"},
        {"id": "mock-urlhaus-2", "url": "https://drop.example.invalid/stage2",
         "url_status": "offline", "date_added": _stamp(now - timedelta(days=5)),
         "threat": "malware_download", "tags": ["mock"], "reporter": "mock"},
    ]}


def malwarebazaar_payload(now: datetime) -> dict[str, Any]:
    """Fixture MalwareBazaar sintética (hashes da string vazia)."""
    recent = now - timedelta(days=1)
    return {"query_status": "ok", "data": [
        {"sha256_hash": SHA256_EMPTY, "sha1_hash": SHA1_EMPTY,
         "md5_hash": MD5_EMPTY, "first_seen": _stamp(recent),
         "last_seen": _stamp(recent), "file_name": "mock-sample.bin",
         "file_type": "bin", "signature": "MockFamily",
         "tags": ["mock"], "reporter": "mock"},
    ]}


def threatfox_payload(now: datetime) -> dict[str, Any]:
    """Fixture ThreatFox sintética (ip:port, domínio e hash)."""
    recent = now - timedelta(days=1)
    return {"query_status": "ok", "data": [
        {"id": "mock-threatfox-1", "ioc": "203.0.113.10:443",
         "ioc_type": "ip:port", "threat_type": "botnet_cc",
         "threat_type_desc": "mock C2", "malware": "mock.malware",
         "malware_printable": "MockMalware", "confidence_level": 75,
         "first_seen": _stamp(recent), "last_seen": _stamp(recent),
         "tags": ["mock", "c2"], "reporter": "mock"},
        {"id": "mock-threatfox-2", "ioc": "c2.example.invalid",
         "ioc_type": "domain", "threat_type": "botnet_cc",
         "malware_printable": "MockMalware", "confidence_level": 60,
         "first_seen": _stamp(recent), "last_seen": None,
         "tags": None, "reporter": "mock"},
        {"id": "mock-threatfox-3", "ioc": SHA256_SYNTHETIC,
         "ioc_type": "sha256_hash", "threat_type": "payload_delivery",
         "malware_printable": "MockMalware", "confidence_level": 88,
         "first_seen": _stamp(recent), "last_seen": _stamp(recent),
         "tags": ["mock"], "reporter": "mock"},
    ]}


def taxii_payload(now: datetime) -> dict[str, Any]:
    """Fixture TAXII 2.1 sintética: envelope com objetos STIX 2.1."""
    recent = now - timedelta(days=1)
    return {"id": "envelope--mock-taxii-1", "more": False, "objects": [
        {"type": "indicator", "spec_version": "2.1",
         "id": "indicator--mock-taxii-1", "pattern_type": "stix",
         "pattern": "[ipv4-addr:value = '192.0.2.77']", "confidence": 75,
         "valid_from": _iso(recent),
         "valid_until": _iso(now + timedelta(days=20)),
         "created": _iso(recent), "modified": _iso(recent),
         "labels": ["mock-taxii"]},
        {"type": "domain-name", "spec_version": "2.1",
         "id": "domain-name--mock-taxii-2",
         "value": "taxii.example.invalid",
         "created": _iso(recent), "modified": _iso(recent)},
        {"type": "malware", "spec_version": "2.1",
         "id": "malware--mock-taxii-3", "name": "MockMalware",
         "created": _iso(recent), "modified": _iso(recent)},
        {"type": "relationship", "spec_version": "2.1",
         "id": "relationship--mock-taxii-4",
         "relationship_type": "indicates",
         "source_ref": "indicator--mock-taxii-1",
         "target_ref": "malware--mock-taxii-3",
         "created": _iso(recent), "modified": _iso(recent)},
    ]}


FIXTURE_BUILDERS: dict[str, Callable[[datetime], dict[str, Any]]] = {
    "misp": misp_payload,
    "opencti": opencti_payload,
    "otx": otx_payload,
    "abuseipdb": abuseipdb_payload,
    "urlhaus": urlhaus_payload,
    "malwarebazaar": malwarebazaar_payload,
    "threatfox": threatfox_payload,
    "taxii": taxii_payload,
}

PROVIDERS = tuple(FIXTURE_BUILDERS)


def mock_payload(provider: str, now: datetime | None = None) -> dict[str, Any]:
    """Cópia profunda da fixture do provedor (mutar não afeta o resto)."""
    try:
        builder = FIXTURE_BUILDERS[provider]
    except KeyError:
        raise KeyError(f"provedor sem fixture: {provider!r} "
                       f"(conhecidos: {', '.join(PROVIDERS)})") from None
    return copy.deepcopy(builder(now or datetime.now(timezone.utc)))


def all_mock_payloads(now: datetime | None = None) -> dict[str, dict[str, Any]]:
    """Todas as fixtures por provedor, no mesmo relógio."""
    now = now or datetime.now(timezone.utc)
    return {name: mock_payload(name, now) for name in PROVIDERS}
