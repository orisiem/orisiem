# ori_vulnscan/intel.py
"""Cruzamento com NVD/CVE, CISA KEV e EPSS — em base local, operavel offline."""
from __future__ import annotations

import csv
import json
import os

from .versions import version_in_ranges

#: Mapeia vendor:product de CPE para a chave de produto usada nos checks.
PRODUCT_ALIASES = {
    "apache:http_server": "apache_httpd",
    "apache:tomcat": "tomcat",
    "openbsd:openssh": "openssh",
    "openbsd:openssh_portable": "openssh",
    "openssl:openssl": "openssl",
    "php:php": "php",
    "f5:nginx": "nginx",
    "nginx:nginx": "nginx",
    "samba:samba": "samba",
    "vsftpd:vsftpd": "vsftpd",
    "proftpd:proftpd": "proftpd",
    "postgresql:postgresql": "postgresql",
    "oracle:mysql": "mysql",
    "microsoft:internet_information_services": "microsoft_iis",
}


class IntelError(Exception):
    pass


class IntelStore:
    """Base local de inteligencia: CVE normalizadas, KEV e EPSS."""

    def __init__(self, data_dir: str | None = None):
        self.nvd: list = []
        self.kev: dict = {}
        self.epss: dict = {}
        if data_dir:
            self.load_dir(data_dir)

    # ------------------------------------------------------------ carga
    def load_dir(self, directory: str) -> None:
        for name, loader in (("nvd.json", self._load_nvd_file),
                             ("kev.json", self._load_kev_file),
                             ("epss.json", self._load_epss_file)):
            path = os.path.join(directory, name)
            if os.path.isfile(path):
                loader(path)

    def _load_nvd_file(self, path):
        with open(path, "r", encoding="utf-8") as fh:
            self.nvd = json.load(fh)

    def _load_kev_file(self, path):
        with open(path, "r", encoding="utf-8") as fh:
            items = json.load(fh)
        self.kev = {item["cve"]: item for item in items}

    def _load_epss_file(self, path):
        with open(path, "r", encoding="utf-8") as fh:
            self.epss = json.load(fh)

    def load_nvd_feed(self, path: str) -> int:
        """Importa o formato JSON da API 2.0 do NVD (vulnerabilities[])."""
        with open(path, "r", encoding="utf-8") as fh:
            payload = json.load(fh)
        entries = []
        for wrapper in payload.get("vulnerabilities", []):
            cve = wrapper.get("cve", {})
            cve_id = cve.get("id")
            if not cve_id:
                continue
            description = next((d.get("value", "") for d in cve.get("descriptions", [])
                                if d.get("lang") == "en"), "")
            cvss, severity = _extract_cvss(cve)
            for product, intervals in _extract_products(cve):
                entries.append({
                    "id": cve_id, "description": description[:400],
                    "cvss": cvss, "severity": severity, "product": product,
                    "intervals": [list(iv) for iv in intervals],
                    "references": [r.get("url") for r in cve.get("references", [])][:5],
                })
        self.nvd.extend(entries)
        return len(entries)

    def load_kev_feed(self, path: str) -> int:
        """Importa o JSON oficial do catalogo CISA KEV."""
        with open(path, "r", encoding="utf-8") as fh:
            payload = json.load(fh)
        count = 0
        for item in payload.get("vulnerabilities", []):
            cve = item.get("cveID")
            if not cve:
                continue
            self.kev[cve] = {
                "cve": cve, "vendor": item.get("vendorProject", ""),
                "product": item.get("product", ""),
                "date_added": item.get("dateAdded", ""),
                "due_date": item.get("dueDate", ""),
                "ransomware": item.get("knownRansomwareCampaignUse", "") == "Known",
                "short": item.get("vulnerabilityName", ""),
            }
            count += 1
        return count

    def load_epss_csv(self, path: str) -> int:
        """Importa o CSV oficial do EPSS (cve,epss,percentile)."""
        count = 0
        with open(path, "r", encoding="utf-8") as fh:
            for row in csv.DictReader(fh):
                cve = row.get("cve") or row.get("CVE")
                if not cve:
                    continue
                self.epss[cve] = {
                    "epss": float(row.get("epss", 0) or 0),
                    "percentile": float(row.get("percentile", 0) or 0),
                    "date": row.get("date", ""),
                }
                count += 1
        return count

    # --------------------------------------------------------- consulta
    def cves_for_product(self, product: str, version: str) -> list:
        if not product or not version:
            return []
        out = []
        for entry in self.nvd:
            if entry.get("product") != product:
                continue
            intervals = [tuple(iv) for iv in entry.get("intervals", [])]
            if version_in_ranges(version, intervals):
                out.append(entry)
        return out

    def is_kev(self, cve: str) -> bool:
        return cve in self.kev

    def epss_for(self, cve: str) -> float:
        return float(self.epss.get(cve, {}).get("epss", 0.0) or 0.0)

    def cvss_for(self, cve: str) -> float | None:
        for entry in self.nvd:
            if entry.get("id") == cve and entry.get("cvss") is not None:
                return float(entry["cvss"])
        return None

    def cve_description(self, cve: str) -> str:
        for entry in self.nvd:
            if entry.get("id") == cve:
                return str(entry.get("description", ""))
        return ""

    def save_dir(self, directory: str) -> None:
        os.makedirs(directory, exist_ok=True)
        with open(os.path.join(directory, "nvd.json"), "w", encoding="utf-8") as fh:
            json.dump(self.nvd, fh, ensure_ascii=False, indent=1)
        with open(os.path.join(directory, "kev.json"), "w", encoding="utf-8") as fh:
            json.dump(list(self.kev.values()), fh, ensure_ascii=False, indent=1)
        with open(os.path.join(directory, "epss.json"), "w", encoding="utf-8") as fh:
            json.dump(self.epss, fh, ensure_ascii=False, indent=1)


def _extract_cvss(cve: dict) -> tuple:
    for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        metrics = (cve.get("metrics") or {}).get(key) or []
        if metrics:
            data = metrics[0].get("cvssData", {})
            return float(data.get("baseScore", 0)), data.get("baseSeverity", "")
    return None, ""


def _extract_products(cve: dict) -> list:
    """Extrai (produto, intervalos) das configuracoes CPE do NVD."""
    found: dict = {}
    for configuration in cve.get("configurations", []):
        for node in configuration.get("nodes", []):
            for match in node.get("cpeMatch", []):
                criteria = match.get("criteria", "")
                parts = criteria.split(":")
                if len(parts) < 5:
                    continue
                key = f"{parts[3]}:{parts[4]}"
                product = PRODUCT_ALIASES.get(key)
                if not product:
                    continue
                low = match.get("versionStartIncluding") or match.get("versionStartExcluding")
                high = match.get("versionEndExcluding")
                if match.get("versionEndIncluding"):
                    high = match["versionEndIncluding"] + ".0z"
                if not low and not high and len(parts) > 5 and parts[5] not in ("*", "-"):
                    low, high = parts[5], parts[5] + ".0z"
                found.setdefault(product, []).append((low, high))
    return list(found.items())