# ori_dfir/ioc.py
"""Extracao de IOCs com proveniencia (caso -> evidencia -> evento -> timestamp) e exportacao para o CTI do ORI."""
from __future__ import annotations

import re

from .timeutil import utc_now

PATTERNS = {
    "sha256": re.compile(r"\b[a-fA-F0-9]{64}\b"),
    "sha1": re.compile(r"\b[a-fA-F0-9]{40}\b"),
    "md5": re.compile(r"\b[a-fA-F0-9]{32}\b"),
    "url": re.compile(r"https?://[^\s\"'<>\)\]]+", re.IGNORECASE),
    "email": re.compile(r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b"),
    "cve": re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.IGNORECASE),
    "ipv4": re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b"),
    "domain": re.compile(
        r"\b(?:[a-z0-9](?:[a-z0-9\-]{0,61}[a-z0-9])?\.)+"
        r"(?:com|net|org|info|biz|io|co|gov|edu|br|ru|cn|xyz|top|online|site|onion)\b",
        re.IGNORECASE,
    ),
}
IGNORE_DOMAINS = {"example.com", "example.org", "example.net", "localhost.localdomain"}


def _valid_ipv4(value: str) -> bool:
    parts = value.split(".")
    if len(parts) != 4:
        return False
    for part in parts:
        if not part.isdigit():
            return False
        if int(part) > 255:
            return False
    return not value.startswith("0.")


def extract_iocs(text: str) -> dict:
    found: dict = {}
    if not text:
        return found
    for kind, pattern in PATTERNS.items():
        values = set()
        for m in pattern.finditer(text):
            v = m.group(0).strip().rstrip(".,;)").lower() if kind in ("domain", "url", "email") else m.group(0).strip()
            if kind == "ipv4" and not _valid_ipv4(v):
                continue
            if kind == "domain" and v.lower() in IGNORE_DOMAINS:
                continue
            values.add(v)
        if values:
            found[kind] = values

    # remove ruido: dominio contido em URL/e-mail; hash contido em sha256
    urls = " ".join(found.get("url", set())).lower()
    emails = " ".join(found.get("email", set())).lower()
    if "domain" in found:
        found["domain"] = {d for d in found["domain"] if d not in urls and d not in emails}
        if not found["domain"]:
            del found["domain"]
    if "sha1" in found and "sha256" in found:
        blob = " ".join(found["sha256"]).lower()
        found["sha1"] = {h for h in found["sha1"] if h.lower() not in blob}
        if not found["sha1"]:
            del found["sha1"]
    if "md5" in found and "sha256" in found:
        blob = " ".join(found["sha256"]).lower()
        found["md5"] = {h for h in found["md5"] if h.lower() not in blob}
        if not found["md5"]:
            del found["md5"]
    return found


def scan_case_events(store, *, tenant_id, case_id, actor, confidence="medium") -> int:
    """Extrai IOCs de todos os eventos normalizados do caso, com proveniencia."""
    store.authorize(case_id, actor, "ioc.extract")
    store.get_case(tenant_id, case_id)
    new_total = 0
    for ev in store.list_events(case_id):
        blob = f"{ev['entity']} {ev['description']} {ev['raw_ref']}"
        for kind, values in extract_iocs(blob).items():
            for value in sorted(values):
                if store.upsert_ioc(
                    case_id, ev["evidence_id"], ev["id"], kind, value,
                    first_seen_utc=ev["timestamp_utc"],
                    context=(ev["description"] or "")[:200], confidence=confidence,
                ):
                    new_total += 1
    store.record_audit(tenant_id, case_id, actor, "ioc.extract", "case", case_id, {"new": new_total})
    return new_total


def scan_evidence_text(store, *, tenant_id, case_id, actor, evidence_id, max_lines=50000,
                       confidence="medium") -> int:
    """Extrai IOCs diretamente do arquivo (texto) da evidencia, anotando linha e trecho."""
    store.authorize(case_id, actor, "ioc.extract")
    store.get_case(tenant_id, case_id)
    ev = store.get_evidence(case_id, evidence_id)
    new_total = 0
    with open(ev["storage_path"], "r", encoding="utf-8", errors="replace") as fh:
        for lineno, line in enumerate(fh, 1):
            if lineno > max_lines:
                break
            for kind, values in extract_iocs(line).items():
                for value in sorted(values):
                    if store.upsert_ioc(
                        case_id, evidence_id, None, kind, value,
                        first_seen_utc="",
                        context=f"{ev['label']} linha {lineno}: {line.strip()[:160]}",
                        confidence=confidence,
                    ):
                        new_total += 1
    store.record_audit(tenant_id, case_id, actor, "ioc.extract_file", "evidence", evidence_id,
                       {"new": new_total})
    return new_total


def export_cti(store, *, tenant_id, case_id, actor) -> dict:
    """Monta o pacote de indicadores com proveniencia para envio ao CTI do ORI."""
    store.authorize(case_id, actor, "ioc.export")
    case = store.get_case(tenant_id, case_id)
    now = utc_now()
    indicators = []
    for r in store.list_iocs(case_id):
        indicators.append({
            "type": r["ioc_type"],
            "value": r["value"],
            "confidence": r["confidence"],
            "first_seen_utc": r["first_seen_utc"] or None,
            "provenance": {
                "module": "ori_dfir",
                "tenant_id": tenant_id,
                "case_code": case["code"],
                "evidence_id": r["evidence_id"],
                "event_id": r["event_id"],
                "context": r["context"],
            },
            "tags": ["ori_dfir", f"case:{case['code']}"],
        })
    payload = {
        "schema": "ori.cti.indicator.v1",
        "source": "ori_dfir",
        "generated_at_utc": now,
        "tenant_id": tenant_id,
        "case_code": case["code"],
        "indicators": indicators,
    }
    store.mark_iocs_exported(case_id, now)
    store.record_audit(tenant_id, case_id, actor, "ioc.export", "case", case_id,
                       {"count": len(indicators)})
    return payload