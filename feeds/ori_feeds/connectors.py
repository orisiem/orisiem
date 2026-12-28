# ori_feeds/connectors.py
"""Conectores leves por formato + coleta incremental (ETag, If-Modified-Since, delta).

Formatos: json, csv, text, misp, stix, misp_feed (manifest.json), taxii (2.1).
Nenhum payload bruto é persistido: só os indicadores normalizados.
"""
from __future__ import annotations

import csv
import gzip
import io
import json
import re
import time
import urllib.parse
from dataclasses import dataclass, field
from datetime import datetime

from .catalog import FeedMeta
from .httpc import FetchError, FetchResult
from .models import (
    RawIndicator, SEVERITY_RANK, guess_type, normalize, now as _now,
)

MB = 1024 * 1024
MAX_SAFE_OBJECTS = 200_000


class ParseError(RuntimeError):
    """Payload não corresponde ao formato declarado no catálogo."""


@dataclass
class ParseStats:
    seen: int = 0
    parsed: int = 0
    invalid: int = 0


# --------------------------------------------------------------------------
# utilidades
# --------------------------------------------------------------------------
def _decode(payload: bytes) -> str:
    if isinstance(payload, str):
        return payload
    try:
        text = payload.decode("utf-8-sig")
    except UnicodeDecodeError:
        text = payload.decode("latin-1", "replace")
    return text


def _as_ts(value) -> int | None:
    if value is None or value == "":
        return None
    if isinstance(value, (int, float)):
        v = int(value)
        return v if v > 0 else None
    s = str(value).strip()
    if s.isdigit():
        return int(s) or None
    try:
        return int(datetime.fromisoformat(s.replace("Z", "+00:00")).timestamp())
    except ValueError:
        pass
    for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%d"):
        try:
            return int(datetime.strptime(s, fmt).timestamp())
        except ValueError:
            continue
    return None


def _iso(ts: float) -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%S.000+00:00", time.gmtime(ts))


def _dig(obj, path: str):
    """Navega caminho pontilhado; listas são atravessadas pelo primeiro item."""
    if not path:
        return None
    cur = obj
    for part in str(path).split("."):
        while isinstance(cur, list):
            cur = cur[0] if cur else None
        if isinstance(cur, dict):
            cur = cur.get(part)
        else:
            return None
    while isinstance(cur, list):
        cur = cur[0] if cur else None
    return cur


def _iter_path(obj, path: str):
    """Itera nós de um caminho pontilhado com suporte a '[]' para listas."""
    if not path:
        yield obj
        return
    parts = [p for p in str(path).split(".") if p]

    def rec(cur, idx):
        if idx == len(parts):
            yield cur
            return
        part = parts[idx]
        is_list = part.endswith("[]")
        name = part[:-2] if is_list else part
        if name:
            if isinstance(cur, dict):
                if name not in cur:
                    return
                cur = cur[name]
            elif isinstance(cur, list) and name.isdigit() and int(name) < len(cur):
                cur = cur[int(name)]
            else:
                return
        if is_list:
            if isinstance(cur, list):
                for item in cur:
                    yield from rec(item, idx + 1)
            return
        yield from rec(cur, idx + 1)

    yield from rec(obj, 0)


def _fix_pair(itype: str, value) -> tuple[str, str]:
    """Normaliza pares do tipo 'ip:port' e 'domain:port' vindos de feeds externos."""
    it = str(itype or "").strip().lower()
    v = str(value or "").strip()
    if it.endswith(":port"):
        it = it[:-5]
        if it in ("ip", "domain") and ":" in v:
            v = v.rsplit(":", 1)[0]
    return it, v


# --------------------------------------------------------------------------
# JSON
# --------------------------------------------------------------------------
def parse_json(feed: FeedMeta, payload: bytes) -> tuple[list[RawIndicator], ParseStats]:
    spec = feed.parser or {}
    try:
        data = json.loads(_decode(payload))
    except json.JSONDecodeError as exc:
        raise ParseError(f"JSON inválido em {feed.feed_id}: {exc}") from exc

    nodes: list = []
    for node in _iter_path(data, spec.get("items_path") or ""):
        if isinstance(node, list):
            nodes.extend(node)
        else:
            nodes.append(node)
    if len(nodes) > MAX_SAFE_OBJECTS:
        nodes = nodes[:MAX_SAFE_OBJECTS]

    itype_fixed = spec.get("itype")
    itype_path = spec.get("itype_path")
    value_path = spec.get("value_path") or "value"
    tags_paths = spec.get("tags_paths") or []
    severity_path = spec.get("severity_path")
    first_path = spec.get("first_seen_path")
    last_path = spec.get("last_seen_path")

    out: list[RawIndicator] = []
    stats = ParseStats()
    for item in nodes:
        stats.seen += 1
        if not isinstance(item, dict):
            stats.invalid += 1
            continue
        raw_value = _dig(item, value_path)
        itype = itype_fixed or (_dig(item, itype_path) if itype_path else None)
        if not raw_value or not itype:
            stats.invalid += 1
            continue
        itype, value = _fix_pair(itype, raw_value)
        if itype == "auto":
            itype = guess_type(value)
        norm = normalize(itype, value) if itype else None
        if norm is None:
            stats.invalid += 1
            continue

        tags: list[str] = []
        for p in tags_paths:
            v = _dig(item, p)
            if isinstance(v, list):
                tags.extend(str(x) for x in v if x)
            elif v not in (None, ""):
                tags.append(str(v))

        sev = _dig(item, severity_path) if severity_path else None
        sev = str(sev).lower() if sev else None
        if sev not in SEVERITY_RANK:
            sev = None

        out.append(RawIndicator(
            itype=norm[0], value=norm[1],
            tags=tuple(t for t in tags if t),
            confidence=spec.get("confidence"),
            severity=sev,
            ttl_days=spec.get("ttl_days"),
            first_seen=_as_ts(_dig(item, first_path)) if first_path else None,
            last_seen=_as_ts(_dig(item, last_path)) if last_path else None,
        ))
    stats.parsed = len(out)
    return out, stats


# --------------------------------------------------------------------------
# CSV
# --------------------------------------------------------------------------
def _csv_rows(text: str, comment: str = "#", delimiter: str = ","):
    lines = [ln for ln in text.splitlines()
             if ln.strip() and not (comment and ln.lstrip().startswith(comment))]
    if not lines:
        return [], []
    reader = csv.reader(io.StringIO("\n".join(lines)), delimiter=delimiter)
    rows = [r for r in reader if r]
    if not rows:
        return [], []
    header = [h.strip().lower() for h in rows[0]]
    return header, rows[1:]


def parse_csv(feed: FeedMeta, payload: bytes) -> tuple[list[RawIndicator], ParseStats]:
    spec = feed.parser or {}
    header, rows = _csv_rows(_decode(payload), spec.get("comment", "#"), spec.get("delimiter", ","))
    stats = ParseStats()
    if not header:
        return [], stats
    idx = {h: i for i, h in enumerate(header)}

    vcol = (spec.get("value_column") or "").lower()
    if vcol not in idx:
        raise ParseError(f"coluna '{vcol}' ausente no CSV de {feed.feed_id}")
    icol = (spec.get("itype_column") or "").lower()
    itype_fixed = spec.get("itype")
    tag_cols = [c.lower() for c in (spec.get("tags_columns") or [])]
    first_col = (spec.get("first_seen_column") or "").lower()
    last_col = (spec.get("last_seen_column") or "").lower()

    out: list[RawIndicator] = []
    for row in rows:
        stats.seen += 1
        if len(row) <= idx[vcol]:
            stats.invalid += 1
            continue
        raw_value = row[idx[vcol]].strip()
        itype = itype_fixed or (row[idx[icol]].strip() if icol in idx and len(row) > idx[icol] else None)
        if not raw_value or not itype:
            stats.invalid += 1
            continue
        itype, value = _fix_pair(itype, raw_value)
        if itype == "auto":
            itype = guess_type(value)
        norm = normalize(itype, value) if itype else None
        if norm is None:
            stats.invalid += 1
            continue

        tags: list[str] = []
        for c in tag_cols:
            if c in idx and len(row) > idx[c]:
                for part in str(row[idx[c]]).split(","):
                    if part.strip():
                        tags.append(part.strip())

        out.append(RawIndicator(
            itype=norm[0], value=norm[1],
            tags=tuple(tags),
            confidence=spec.get("confidence"),
            ttl_days=spec.get("ttl_days"),
            first_seen=_as_ts(row[idx[first_col]]) if first_col in idx and len(row) > idx[first_col] else None,
            last_seen=_as_ts(row[idx[last_col]]) if last_col in idx and len(row) > idx[last_col] else None,
        ))
    stats.parsed = len(out)
    return out, stats


# --------------------------------------------------------------------------
# TEXTO
# --------------------------------------------------------------------------
def parse_text(feed: FeedMeta, payload: bytes) -> tuple[list[RawIndicator], ParseStats]:
    spec = feed.parser or {}
    comment = spec.get("comment", "#")
    itype_fixed = spec.get("itype", "auto")
    separator = spec.get("separator")
    col = int(spec.get("columns", 0) or 0)
    tag_cols = [int(i) for i in (spec.get("tag_columns") or [])]

    out: list[RawIndicator] = []
    stats = ParseStats()
    for line in _decode(payload).splitlines():
        raw = line.strip()
        if not raw:
            continue
        if comment and raw.startswith(comment):
            continue
        if comment:
            raw = re.split(r"\s+" + re.escape(comment), raw)[0].strip()
        if not raw:
            continue
        stats.seen += 1
        parts = [p.strip() for p in raw.split(separator)] if separator else raw.split()
        if len(parts) <= col:
            stats.invalid += 1
            continue
        value = parts[col]
        itype = guess_type(value) if itype_fixed == "auto" else itype_fixed
        norm = normalize(itype, value) if itype else None
        if norm is None:
            stats.invalid += 1
            continue
        tags = tuple(parts[i] for i in tag_cols if i < len(parts) and parts[i])
        out.append(RawIndicator(
            itype=norm[0], value=norm[1], tags=tags,
            confidence=spec.get("confidence"),
            ttl_days=spec.get("ttl_days"),
        ))
    stats.parsed = len(out)
    return out, stats


# --------------------------------------------------------------------------
# MISP
# --------------------------------------------------------------------------
def _misp_events(data) -> list[dict]:
    if isinstance(data, list):
        return [d.get("Event", d) if isinstance(d, dict) else {} for d in data]
    if not isinstance(data, dict):
        return []
    if "response" in data and isinstance(data["response"], list):
        return [x.get("Event", x) if isinstance(x, dict) else {} for x in data["response"]]
    if "Event" in data and isinstance(data["Event"], dict):
        return [data["Event"]]
    if "Attribute" in data or "Object" in data:
        return [data]
    return []


def parse_misp_events(feed: FeedMeta, events: list[dict]) -> tuple[list[RawIndicator], ParseStats]:
    spec = feed.parser or {}
    out: list[RawIndicator] = []
    stats = ParseStats()
    for event in events or []:
        if not isinstance(event, dict):
            continue
        ev_tags = [t.get("name") for t in (event.get("Tag") or [])
                   if isinstance(t, dict) and t.get("name")]
        attrs = list(event.get("Attribute") or [])
        for obj in event.get("Object") or []:
            if isinstance(obj, dict):
                attrs.extend(obj.get("Attribute") or [])
        for attr in attrs:
            if not isinstance(attr, dict):
                continue
            stats.seen += 1
            if attr.get("deleted") or attr.get("to_ids") is False:
                stats.invalid += 1
                continue
            itype = attr.get("type")
            value = attr.get("value")
            if not itype or not value:
                stats.invalid += 1
                continue
            norm = normalize(itype, value)
            if norm is None:
                stats.invalid += 1
                continue
            tags = list(ev_tags)
            for t in attr.get("Tag") or []:
                if isinstance(t, dict) and t.get("name"):
                    tags.append(t["name"])
            out.append(RawIndicator(
                itype=norm[0], value=norm[1],
                tags=tuple(str(t) for t in tags if t),
                confidence=spec.get("confidence"),
                ttl_days=spec.get("ttl_days"),
                first_seen=_as_ts(attr.get("first_seen")),
                last_seen=_as_ts(attr.get("timestamp")),
            ))
    stats.parsed = len(out)
    return out, stats


def parse_misp(feed: FeedMeta, payload: bytes) -> tuple[list[RawIndicator], ParseStats]:
    try:
        data = json.loads(_decode(payload))
    except json.JSONDecodeError as exc:
        raise ParseError(f"MISP inválido em {feed.feed_id}: {exc}") from exc
    return parse_misp_events(feed, _misp_events(data))


# --------------------------------------------------------------------------
# STIX 2.1
# --------------------------------------------------------------------------
_STIX_PATTERN = re.compile(r"\[\s*([a-z0-9-]+)\s*:\s*([^=\]]+?)\s*=\s*'([^']+)'\s*\]", re.I)
_STIX_TYPES = {
    "ipv4-addr": "ip", "ipv6-addr": "ip", "domain-name": "domain",
    "url": "url", "email-addr": "email",
}


def _stix_type(otype: str, prop: str) -> str | None:
    if otype == "file":
        if "sha-256" in prop:
            return "sha256"
        if "sha-1" in prop:
            return "sha1"
        if "md5" in prop:
            return "md5"
        return None
    return _STIX_TYPES.get(otype)


def parse_stix_objects(feed: FeedMeta, objects: list[dict]) -> tuple[list[RawIndicator], ParseStats]:
    spec = feed.parser or {}
    out: list[RawIndicator] = []
    stats = ParseStats()
    ts_now = _now()
    for obj in objects or []:
        if not isinstance(obj, dict):
            continue
        if obj.get("type") not in ("indicator", "observed-data"):
            continue
        pattern = obj.get("pattern") or ""
        labels = [str(x) for x in (obj.get("labels") or [])]
        name = obj.get("name")
        conf = obj.get("confidence")
        valid_until = _as_ts(obj.get("valid_until"))
        ttl = spec.get("ttl_days")
        if valid_until and valid_until > ts_now:
            ttl = max(1, (valid_until - ts_now) // 86400)
        for match in _STIX_PATTERN.finditer(pattern):
            otype, prop, val = match.group(1).lower(), match.group(2).lower(), match.group(3)
            itype = _stix_type(otype, prop)
            if not itype:
                continue
            stats.seen += 1
            norm = normalize(itype, val)
            if norm is None:
                stats.invalid += 1
                continue
            tags = labels + ([str(name)] if name else [])
            out.append(RawIndicator(
                itype=norm[0], value=norm[1],
                tags=tuple(t for t in tags if t),
                confidence=conf if isinstance(conf, int) else spec.get("confidence"),
                ttl_days=ttl,
                first_seen=_as_ts(obj.get("valid_from")),
                last_seen=_as_ts(obj.get("modified") or obj.get("created")),
            ))
    stats.parsed = len(out)
    return out, stats


def parse_stix(feed: FeedMeta, payload: bytes) -> tuple[list[RawIndicator], ParseStats]:
    try:
        data = json.loads(_decode(payload))
    except json.JSONDecodeError as exc:
        raise ParseError(f"STIX inválido em {feed.feed_id}: {exc}") from exc
    objects = data.get("objects") if isinstance(data, dict) else data
    return parse_stix_objects(feed, objects or [])


# --------------------------------------------------------------------------
# dispatcher
# --------------------------------------------------------------------------
def parse_payload(feed: FeedMeta, payload: bytes) -> tuple[list[RawIndicator], ParseStats]:
    fmt = (feed.fmt or "").lower()
    if fmt == "json":
        return parse_json(feed, payload)
    if fmt == "csv":
        return parse_csv(feed, payload)
    if fmt == "text":
        return parse_text(feed, payload)
    if fmt == "misp":
        return parse_misp(feed, payload)
    if fmt == "misp_feed":
        return parse_misp(feed, payload)
    if fmt == "stix":
        return parse_stix(feed, payload)
    raise ParseError(f"formato não suportado: {fmt}")


# --------------------------------------------------------------------------
# coleta incremental
# --------------------------------------------------------------------------
def build_url(feed: FeedMeta, state=None, now: float | None = None) -> str:
    """Resolve placeholders do catálogo: {start}/{end} (delta) e {cursor}/{key}."""
    now = time.time() if now is None else float(now)
    url = feed.url
    spec = feed.parser or {}
    if "{start}" in url or "{end}" in url:
        window_days = int(spec.get("window_days", 1))
        end = now
        start = now - window_days * 86400
        last_ok = getattr(state, "last_success_ts", 0) or 0
        if last_ok:
            start = max(start, last_ok - 3600)
        url = url.replace("{start}", urllib.parse.quote(_iso(start)))
        url = url.replace("{end}", urllib.parse.quote(_iso(end)))
    if "{cursor}" in url:
        cursor = (getattr(state, "cursor", "") or "") if state else ""
        url = url.replace("{cursor}", urllib.parse.quote(cursor))
    if "{key}" in url:
        url = url.replace("{key}", urllib.parse.quote(spec.get("_key", "")))
    return url


def compress_payload(payload: bytes) -> bytes:
    """Compressão gzip determinística (mtime=0) para spool temporário."""
    buf = io.BytesIO()
    with gzip.GzipFile(fileobj=buf, mode="wb", mtime=0) as gz:
        gz.write(payload)
    return buf.getvalue()


def decompress_payload(payload: bytes) -> bytes:
    return gzip.decompress(payload)


# --------------------------------------------------------------------------
# conectores de protocolo
# --------------------------------------------------------------------------
class MispFeedConnector:
    """Feed MISP em diretório: manifest.json + eventos JSON individuais."""

    def __init__(self, base_url: str, max_events: int = 40):
        self.base_url = base_url.rstrip("/") + "/"
        self.max_events = max(1, int(max_events))

    def manifest(self, client) -> list[dict]:
        res: FetchResult = client.get(
            self.base_url + "manifest.json",
            headers={"Accept": "application/json"}, max_bytes=8 * MB,
        )
        if not res.ok:
            raise FetchError(f"manifest HTTP {res.status} em {self.base_url}")
        try:
            data = json.loads(_decode(res.body))
        except json.JSONDecodeError as exc:
            raise ParseError(f"manifest.json inválido: {exc}") from exc
        entries: list[dict] = []
        if isinstance(data, dict):
            for name, meta in data.items():
                if not isinstance(meta, dict):
                    continue
                ev = meta.get("Event") if isinstance(meta.get("Event"), dict) else meta
                entries.append({
                    "file": name,
                    "timestamp": _as_ts(meta.get("timestamp") or ev.get("timestamp")
                                        or meta.get("date")) or 0,
                })
        elif isinstance(data, list):
            for meta in data:
                if not isinstance(meta, dict):
                    continue
                fname = meta.get("value") or meta.get("file") or meta.get("name")
                entries.append({"file": fname, "timestamp": _as_ts(meta.get("timestamp")) or 0})
        entries = [e for e in entries if e.get("file")]
        entries.sort(key=lambda e: e["timestamp"], reverse=True)
        return entries

    def select(self, entries: list[dict], since: int = 0, limit: int | None = None) -> list[dict]:
        limit = self.max_events if limit is None else int(limit)
        return [e for e in entries if e["timestamp"] > int(since or 0)][:limit]

    def fetch_event(self, client, entry: dict) -> bytes | None:
        res = client.get(self.base_url + entry["file"],
                         headers={"Accept": "application/json"}, max_bytes=4 * MB)
        return res.body if res.ok else None


class TaxiiConnector:
    """TAXII 2.1 mínimo: descoberta, coleções e paginação por `next`."""

    def __init__(self, base_url: str, collection_id: str = "", api_root: str = "",
                 token: str = ""):
        self.base_url = base_url.rstrip("/")
        self.collection_id = collection_id
        self.api_root = api_root.rstrip("/")
        self.token = token

    def _headers(self) -> dict:
        hdrs = {"Accept": "application/taxii+json;version=2.1"}
        if self.token:
            hdrs["Authorization"] = f"Bearer {self.token}"
        return hdrs

    def discover(self, client) -> list[str]:
        res = client.get(self.base_url + "/taxii2/", headers=self._headers(), max_bytes=2 * MB)
        if not res.ok:
            raise FetchError(f"descoberta TAXII HTTP {res.status}")
        data = json.loads(_decode(res.body))
        return list(data.get("api_roots") or [])

    def objects_url(self) -> str:
        root = self.api_root or f"{self.base_url}/taxii2"
        return f"{root}/collections/{self.collection_id}/objects/"

    def poll(self, client, added_after: str | None = None,
             limit: int = 100) -> tuple[list[dict], str]:
        url = self.objects_url()
        base_params = {"limit": str(int(limit))}
        if added_after:
            base_params["added_after"] = added_after
        objects: list[dict] = []
        next_token = ""
        for _ in range(20):
            params = dict(base_params)
            if next_token:
                params["next"] = next_token
            res = client.get(url + "?" + urllib.parse.urlencode(params),
                             headers=self._headers(), max_bytes=16 * MB)
            if not res.ok:
                raise FetchError(f"TAXII HTTP {res.status} em {url}")
            data = json.loads(_decode(res.body))
            objects.extend(data.get("objects") or [])
            if data.get("more") and data.get("next"):
                next_token = str(data["next"])
                if len(objects) >= MAX_SAFE_OBJECTS:
                    break
                continue
            break
        return objects, next_token