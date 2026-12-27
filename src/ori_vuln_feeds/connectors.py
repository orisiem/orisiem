"""Conectores mock/fixture de feeds de vulnerabilidade — zero rede.

Cada fonte pública tem um parser puro (payload já em memória →
registros normalizados) e um conector mock que o alimenta a partir de
fixture embutida, dict/list passado pelo chamador ou arquivo local:

- ``parse_nvd`` / :class:`MockNvdConnector` — NVD API 2.0
  (``{"vulnerabilities": [{"cve": {...}}]}``), CVSS/CWE/CPE.
- ``parse_cisa_kev`` / :class:`MockCisaKevConnector` — catálogo KEV
  (``{"vulnerabilities": [{cveID, dateAdded, dueDate, ...}]}``).
- ``parse_epss`` / :class:`MockEpssConnector` — FIRST EPSS, JSON da API
  (``{"data": [{cve, epss, percentile, date}]}``) ou CSV diário
  (com linhas de comentário ``#model_version...``).
- ``parse_osv`` / :class:`MockOsvConnector` — OSV (objeto único, lista
  ou ``{"vulns": [...]}``), pacotes/faixas/versões corrigidas.
- ``parse_github_advisory`` / :class:`MockGitHubAdvisoryConnector` —
  GitHub Advisory Database REST (``ghsa_id``, ``cvss``, ``vulnerabilities``).

Princípios (mesmos do resto do MVP): **nenhuma rede e nenhuma chave** —
``from_file`` recusa ``http(s)://``; feed remoto real, se um dia
existir, entra por conector próprio com credencial em cofre. Item
inválido vai para quarentena (:class:`ParseResult`), não derruba a
ingestão (salvo ``strict=True``). Limites de tamanho/quantidade.
"""
from __future__ import annotations

import copy
import csv
import io
import json
import re
from pathlib import Path
from typing import Any, Callable
from urllib.parse import urlsplit

from .cvss import cvss_v3_base_score
from .models import (MAX_INPUT_BYTES, MAX_RECORDS, AffectedPackage, ParseResult,
                     VulnerabilityRecord, VulnFeedError, clean_text,
                     normalize_severity, parse_datetime, parse_score)

_ECOSYSTEM_ALIASES = {"pip": "pypi", "pypi": "pypi", "npm": "npm",
                      "maven": "maven", "nuget": "nuget", "rubygems": "rubygems",
                      "go": "go", "golang": "go", "composer": "composer",
                      "packagist": "composer", "crates.io": "crates.io",
                      "rust": "crates.io", "cargo": "crates.io",
                      "github actions": "github actions"}
_URL_RE = re.compile(r"https?://[^\s'\"<>)\]]+")


def _ecosystem(value: Any) -> str:
    """Normaliza o nome do ecossistema para o alias canônico."""
    text = clean_text(value, 64).lower()
    return _ECOSYSTEM_ALIASES.get(text, text)


def _safe_url(value: Any) -> str | None:
    """Referência só http/https e sem credencial embutida."""
    text = clean_text(value, 2_048)
    if not text or any(ord(c) < 0x20 or c == " " for c in text):
        return None
    parts = urlsplit(text)
    if parts.scheme.lower() not in ("http", "https") or not parts.hostname:
        return None
    if parts.username or parts.password:
        return None
    return text


def _dict_list(raw: Any) -> list[dict[str, Any]]:
    """Só os itens-objeto de uma lista (string/dict único vira [item]).

    Subcampo malformado de feed (ex.: ``affected: ["x"]``) é ignorado
    em vez de derrubar o parse com AttributeError fora da quarentena.
    """
    if isinstance(raw, dict):
        return [raw]
    if isinstance(raw, list):
        return [item for item in raw if isinstance(item, dict)]
    return []


def _str_list(raw: Any) -> list[str]:
    """Lista de strings; string única é UM item, nunca por caractere."""
    if raw in (None, ""):
        return []
    if isinstance(raw, str):
        return [raw]
    if isinstance(raw, (list, tuple)):
        return [str(v) for v in raw if v not in (None, "")]
    return [str(raw)]


def _references(raw: Any) -> list[str]:
    """Extrai referências seguras (http/https sem credencial), sem duplicar."""
    refs: list[str] = []
    if isinstance(raw, str):
        raw = [raw]
    if isinstance(raw, list):
        for item in raw:
            url = item.get("url") if isinstance(item, dict) else item
            safe = _safe_url(url)
            if safe and safe not in refs:
                refs.append(safe)
    return refs


def _coerce_json(payload: Any) -> Any:
    """Aceita dict/list ou texto/bytes JSON dentro do limite de tamanho."""
    if isinstance(payload, (dict, list)):
        return payload
    if isinstance(payload, (str, bytes)):
        text = payload.decode("utf-8") if isinstance(payload, bytes) else payload
        if len(text.encode("utf-8", "ignore")) > MAX_INPUT_BYTES:
            raise VulnFeedError(f"payload maior que {MAX_INPUT_BYTES} bytes")
        try:
            return json.loads(text)
        except json.JSONDecodeError as exc:
            raise VulnFeedError(f"payload não é JSON válido: {exc}") from exc
    raise VulnFeedError(f"payload não suportado: {type(payload).__name__}")


def _items(data: Any, *keys: str) -> list[Any]:
    """Extrai a lista de itens pela chave conhecida, ou o objeto único."""
    if isinstance(data, list):
        return data
    if isinstance(data, dict):
        for key in keys:
            if isinstance(data.get(key), list):
                return data[key]
        return [data]
    raise VulnFeedError("payload deve ser objeto ou lista")


def _run(items: list[Any], convert: Callable[[Any], VulnerabilityRecord],
         *, strict: bool) -> ParseResult:
    """Converte itens com quarentena por item (strict relança o erro)."""
    result = ParseResult()
    for idx, item in enumerate(items):
        if idx >= MAX_RECORDS:
            result._reject(idx, f"limite de {MAX_RECORDS} registros")
            break
        try:
            if not isinstance(item, dict):
                raise VulnFeedError(f"item não é objeto: {type(item).__name__}")
            result.records.append(convert(item))
        except VulnFeedError as exc:
            if strict:
                raise
            result._reject(idx, str(exc))
    return result


# --------------------------------------------------------------------- NVD
def _nvd_cvss(metrics: dict[str, Any]) -> tuple[float | None, str | None, str | None]:
    """Prefere CVSS v3.1 > v3.0 > v4.0 > v2; dentro da versão, Primary."""
    if not isinstance(metrics, dict):
        return None, None, None
    for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV40", "cvssMetricV2"):
        entries = _dict_list(metrics.get(key))
        entries = sorted(entries, key=lambda e: 0 if str(e.get("type", "")).lower()
                         == "primary" else 1)
        for entry in entries:
            data = entry.get("cvssData") if isinstance(
                entry.get("cvssData"), dict) else {}
            if data.get("baseScore") is not None:
                return (parse_score(data["baseScore"], low=0, high=10, name="cvss"),
                        clean_text(data.get("vectorString"), 256) or None,
                        normalize_severity(data.get("baseSeverity")))
    return None, None, None


def _nvd_affected(configurations: Any) -> list[AffectedPackage]:
    """Extrai pacotes afetados dos CPEs das configurações NVD."""
    packages: dict[tuple[str, str], AffectedPackage] = {}
    for config in _dict_list(configurations):
        for node in _dict_list(config.get("nodes")):
            for match in _dict_list(node.get("cpeMatch")):
                criteria = clean_text(match.get("criteria"), 512)
                parts = criteria.split(":")
                # cpe:2.3:a:vendor:product:version:...
                if len(parts) < 6 or parts[0] != "cpe":
                    continue
                vendor, product = parts[3].replace("\\", ""), parts[4].replace("\\", "")
                name = f"{vendor}:{product}"
                pkg = packages.setdefault(("cpe", name.lower()),
                                          AffectedPackage("cpe", name))
                rng = criteria
                if match.get("versionEndExcluding"):
                    rng += f" <{match['versionEndExcluding']}"
                if match.get("versionStartIncluding"):
                    rng += f" >={match['versionStartIncluding']}"
                if rng not in pkg.vulnerable_ranges:
                    pkg.vulnerable_ranges.append(rng)
    return list(packages.values())


def _nvd_record(item: dict[str, Any]) -> VulnerabilityRecord:
    """Converte um item NVD em registro normalizado."""
    cve = item.get("cve") if isinstance(item.get("cve"), dict) else item
    descriptions = _dict_list(cve.get("descriptions"))
    description = next((d.get("value") for d in descriptions
                        if str(d.get("lang", "")).lower() == "en"),
                       descriptions[0].get("value") if descriptions else "")
    score, vector, severity = _nvd_cvss(cve.get("metrics") or {})
    cwes = [desc.get("value") for weakness in _dict_list(cve.get("weaknesses"))
            for desc in _dict_list(weakness.get("description"))]
    return VulnerabilityRecord(
        id=cve.get("id"), title=clean_text(description, 512).split(". ")[0],
        description=description or "", published=cve.get("published"),
        modified=cve.get("lastModified") or cve.get("modified"),
        cvss_score=score, cvss_vector=vector, cvss_severity=severity,
        cwe_ids=cwes, affected=_nvd_affected(cve.get("configurations")),
        references=_references(cve.get("references")), sources=["nvd"],
        status=cve.get("vulnStatus"))


def parse_nvd(payload: Any, *, strict: bool = False) -> ParseResult:
    """Payload NVD API 2.0 (dict/list/texto JSON) → registros normalizados."""
    return _run(_items(_coerce_json(payload), "vulnerabilities"),
                _nvd_record, strict=strict)


# ---------------------------------------------------------------- CISA KEV
def _kev_record(item: dict[str, Any]) -> VulnerabilityRecord:
    """Converte um item do catálogo CISA KEV em registro normalizado."""
    ransomware_raw = str(item.get("knownRansomwareCampaignUse") or "").strip().lower()
    ransomware = True if ransomware_raw == "known" else \
        False if ransomware_raw in ("none", "no") else None  # "Unknown" = None
    vendor, product = clean_text(item.get("vendorProject"), 256), \
        clean_text(item.get("product"), 256)
    affected = [AffectedPackage("", f"{vendor}:{product}" if vendor else product)] \
        if product else []
    notes_refs = _references(_URL_RE.findall(str(item.get("notes") or "")))
    return VulnerabilityRecord(
        id=item.get("cveID") or item.get("cve_id") or item.get("id"),
        title=item.get("vulnerabilityName") or "",
        description=item.get("shortDescription") or "",
        kev=True, kev_date_added=item.get("dateAdded"),
        kev_due_date=item.get("dueDate"), kev_ransomware=ransomware,
        affected=affected, references=notes_refs, sources=["cisa-kev"],
        vendor=vendor or None, product=product or None,
        status="kev")


def parse_cisa_kev(payload: Any, *, strict: bool = False) -> ParseResult:
    """Catálogo CISA KEV (dict com ``vulnerabilities`` ou lista)."""
    return _run(_items(_coerce_json(payload), "vulnerabilities"),
                _kev_record, strict=strict)


# -------------------------------------------------------------------- EPSS
def _epss_record(item: dict[str, Any]) -> VulnerabilityRecord:
    """Converte uma linha/item EPSS em registro normalizado."""
    return VulnerabilityRecord(
        id=item.get("cve") or item.get("cve_id") or item.get("id"),
        epss_score=parse_score(item.get("epss"), low=0, high=1, name="epss"),
        epss_percentile=parse_score(item.get("percentile"), low=0, high=1,
                                    name="epss_percentile"),
        epss_date=item.get("date") or item.get("score_date"), sources=["epss"])


def parse_epss(payload: Any, *, strict: bool = False) -> ParseResult:
    """EPSS JSON da API (``{"data": [...]}``), lista, ou CSV diário.

    O CSV oficial traz comentários ``#model_version:...,score_date:...``
    antes do cabeçalho ``cve,epss,percentile`` — tratados aqui.
    """
    if isinstance(payload, (str, bytes)):
        text = payload.decode("utf-8") if isinstance(payload, bytes) else payload
        if len(text.encode("utf-8", "ignore")) > MAX_INPUT_BYTES:
            raise VulnFeedError(f"payload maior que {MAX_INPUT_BYTES} bytes")
        if not text.lstrip().startswith(("{", "[")):
            score_date = None
            lines = []
            for line in text.splitlines():
                if line.startswith("#"):
                    found = re.search(r"score_date[:=]\s*([0-9T:+-]+)", line)
                    if found:
                        score_date = found.group(1)
                    continue
                lines.append(line)
            reader = csv.DictReader(io.StringIO("\n".join(lines)))
            if not reader.fieldnames or "cve" not in \
                    [str(f).strip().lower() for f in reader.fieldnames]:
                raise VulnFeedError("CSV EPSS sem cabeçalho cve,epss,percentile")
            rows = [{str(k).strip().lower(): (v.strip() if isinstance(v, str) else v)
                     for k, v in row.items() if k} for row in reader]
            for row in rows:
                row.setdefault("date", score_date)
            return _run(rows, _epss_record, strict=strict)
    return _run(_items(_coerce_json(payload), "data", "epss"),
                _epss_record, strict=strict)


# --------------------------------------------------------------------- OSV
def _osv_range(rng: dict[str, Any]) -> tuple[str, list[str]]:
    """Eventos OSV → faixa legível + versões corrigidas."""
    introduced = fixed = last_affected = limit = None
    fixed_versions: list[str] = []
    for event in _dict_list(rng.get("events")):
        if event.get("introduced") is not None:
            introduced = str(event["introduced"])
        if event.get("fixed") is not None:
            fixed = str(event["fixed"])
            fixed_versions.append(fixed)
        if event.get("last_affected") is not None:
            last_affected = str(event["last_affected"])
        if event.get("limit") is not None:
            limit = str(event["limit"])
    parts = []
    if introduced and introduced != "0":
        parts.append(f">={introduced}")
    if fixed:
        parts.append(f"<{fixed}")
    if last_affected:
        parts.append(f"<={last_affected}")
    if limit and limit != "*":
        parts.append(f"<{limit}")
    return ", ".join(parts) or "*", fixed_versions


def _osv_record(item: dict[str, Any]) -> VulnerabilityRecord:
    """Converte um registro OSV em vulnerabilidade normalizada."""
    score = vector = severity = None
    if isinstance(item.get("severity"), str):
        severity = normalize_severity(item["severity"])
    for entry in _dict_list(item.get("severity")):
        kind = str(entry.get("type") or "").upper()
        raw = clean_text(entry.get("score"), 256)
        if kind.startswith("CVSS") and raw:
            vector = vector or raw
            if score is None:
                score = cvss_v3_base_score(raw)  # v4 → None (sem chute)
        elif kind in ("", "SEVERITY"):
            severity = severity or normalize_severity(raw)
    database = item.get("database_specific") if isinstance(
        item.get("database_specific"), dict) else {}
    severity = severity or normalize_severity(database.get("severity"))
    affected: list[AffectedPackage] = []
    for entry in _dict_list(item.get("affected")):
        package = entry.get("package") if isinstance(
            entry.get("package"), dict) else {}
        ranges, fixed = [], []
        for rng in _dict_list(entry.get("ranges")):
            text, fixed_versions = _osv_range(rng)
            ranges.append(text)
            fixed.extend(fixed_versions)
        affected.append(AffectedPackage(
            ecosystem=_ecosystem(package.get("ecosystem")),
            name=package.get("name") or "", purl=package.get("purl"),
            vulnerable_ranges=ranges, fixed_versions=fixed,
            versions=_str_list(entry.get("versions"))))
    return VulnerabilityRecord(
        id=item.get("id"), aliases=_str_list(item.get("aliases")),
        title=item.get("summary") or "", description=item.get("details") or "",
        published=item.get("published"), modified=item.get("modified"),
        cvss_score=score, cvss_vector=vector, cvss_severity=severity,
        cwe_ids=_str_list(database.get("cwe_ids")),
        affected=affected, references=_references(item.get("references")),
        sources=["osv"], status="withdrawn" if item.get("withdrawn") else None)


def parse_osv(payload: Any, *, strict: bool = False) -> ParseResult:
    """OSV: objeto único, lista ou resposta de query ``{"vulns": [...]}``."""
    return _run(_items(_coerce_json(payload), "vulns"), _osv_record, strict=strict)


# ---------------------------------------------------------- GitHub Advisory
def _github_record(item: dict[str, Any]) -> VulnerabilityRecord:
    """Converte um advisory do GitHub em registro normalizado."""
    cvss = item.get("cvss") if isinstance(item.get("cvss"), dict) else {}
    vector = clean_text(cvss.get("vector_string") or cvss.get("vectorString"),
                        256) or None
    score = parse_score(cvss.get("score"), low=0, high=10, name="cvss")
    if score is None and vector:
        score = cvss_v3_base_score(vector)
    affected: list[AffectedPackage] = []
    for entry in _dict_list(item.get("vulnerabilities")):
        package = entry.get("package") if isinstance(
            entry.get("package"), dict) else {}
        patched = entry.get("first_patched_version")
        if isinstance(patched, dict):
            patched = patched.get("identifier")
        affected.append(AffectedPackage(
            ecosystem=_ecosystem(package.get("ecosystem")),
            name=package.get("name") or "",
            vulnerable_ranges=[str(entry["vulnerable_version_range"])]
            if entry.get("vulnerable_version_range") else [],
            fixed_versions=[str(patched)] if patched else []))
    aliases = [item["cve_id"]] if item.get("cve_id") else []
    # forma GraphQL: identifiers[] {type: CVE/GHSA, value: ...}
    for ident in _dict_list(item.get("identifiers")):
        value = ident.get("value")
        if value and str(value) not in aliases and \
                str(value) != str(item.get("ghsa_id") or item.get("id")):
            aliases.append(str(value))
    if not item.get("cve_id"):
        cve_alias = next((a for a in aliases
                          if str(a).upper().startswith("CVE-")), None)
    else:
        cve_alias = item["cve_id"]
    refs = _references(item.get("references"))
    html_url = _safe_url(item.get("html_url"))
    if html_url and html_url not in refs:
        refs.insert(0, html_url)
    return VulnerabilityRecord(
        id=item.get("ghsa_id") or item.get("id"), aliases=aliases,
        cve_id=cve_alias, title=item.get("summary") or "",
        description=item.get("description") or "",
        published=item.get("published_at") or item.get("publishedAt"),
        modified=item.get("updated_at") or item.get("updatedAt"),
        cvss_score=score, cvss_vector=vector,
        cvss_severity=normalize_severity(item.get("severity")),
        cwe_ids=[str(c.get("cwe_id")) for c in _dict_list(item.get("cwes"))
                 if c.get("cwe_id")] + _str_list(item.get("cwe_ids")),
        affected=affected, references=refs, sources=["github-advisory"],
        status="withdrawn" if item.get("withdrawn_at") else None)


def parse_github_advisory(payload: Any, *, strict: bool = False) -> ParseResult:
    """GitHub Advisory Database REST: lista ou objeto único."""
    return _run(_items(_coerce_json(payload), "advisories", "data"),
                _github_record, strict=strict)


# ------------------------------------------------------- conectores mock
class FixtureConnector:
    """Base mock: alimenta um parser a partir de fixture/payload/arquivo.

    Sem payload, usa a fixture sintética embutida da fonte. Nunca faz
    rede: ``from_file`` recusa URL de propósito.
    """
    source = "fixture"
    _parser: Callable[..., ParseResult] = staticmethod(lambda payload, **kw: ParseResult())
    _fixture_name = ""

    def __init__(self, payload: Any = None) -> None:
        """Guarda o payload dado; sem payload, usa a fixture da fonte."""
        self._payload = payload

    @property
    def payload(self) -> Any:
        """Payload em cópia profunda, ou a fixture sintética embutida."""
        if self._payload is None:
            from .fixtures import get_fixture  # tardio: evita ciclo
            return get_fixture(self._fixture_name)
        return copy.deepcopy(self._payload)

    def fetch(self, *, strict: bool = False) -> ParseResult:
        """Faz o parse do payload e devolve registros + quarentena."""
        return type(self)._parser(self.payload, strict=strict)

    def fetch_records(self) -> list[VulnerabilityRecord]:
        """Atalho: só os registros aceitos do parse."""
        return self.fetch().records

    @classmethod
    def from_file(cls, path: str | Path) -> "FixtureConnector":
        """Cria o conector de arquivo local; URL é recusada (offline)."""
        text_path = str(path)
        if re.match(r"(?i)^https?://", text_path):
            raise VulnFeedError(
                "conector mock offline: from_file não busca URL (sem rede)")
        file_path = Path(path)
        if file_path.stat().st_size > MAX_INPUT_BYTES:
            raise VulnFeedError(f"arquivo maior que {MAX_INPUT_BYTES} bytes")
        return cls(file_path.read_text(encoding="utf-8"))


class MockNvdConnector(FixtureConnector):
    """Conector mock do NVD (fixture/payload/arquivo, sem rede)."""
    source, _fixture_name = "nvd", "nvd"
    _parser = staticmethod(parse_nvd)


class MockCisaKevConnector(FixtureConnector):
    """Conector mock do CISA KEV (fixture/payload/arquivo, sem rede)."""
    source, _fixture_name = "cisa-kev", "cisa_kev"
    _parser = staticmethod(parse_cisa_kev)


class MockEpssConnector(FixtureConnector):
    """Conector mock do EPSS (fixture/payload/arquivo, sem rede)."""
    source, _fixture_name = "epss", "epss"
    _parser = staticmethod(parse_epss)


class MockOsvConnector(FixtureConnector):
    """Conector mock do OSV (fixture/payload/arquivo, sem rede)."""
    source, _fixture_name = "osv", "osv"
    _parser = staticmethod(parse_osv)


class MockGitHubAdvisoryConnector(FixtureConnector):
    """Conector mock do GitHub Advisory (sem rede)."""
    source, _fixture_name = "github-advisory", "github_advisory"
    _parser = staticmethod(parse_github_advisory)


# Aliases no vocabulário "fixture" (mesma classe, outro nome).
NvdFixtureConnector = MockNvdConnector
CisaKevFixtureConnector = MockCisaKevConnector
EpssFixtureConnector = MockEpssConnector
OsvFixtureConnector = MockOsvConnector
GitHubAdvisoryFixtureConnector = MockGitHubAdvisoryConnector

ALL_MOCK_CONNECTORS = (MockNvdConnector, MockCisaKevConnector, MockEpssConnector,
                       MockOsvConnector, MockGitHubAdvisoryConnector)
