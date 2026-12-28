# ori_feeds/store.py
"""Persistência do ORI FEEDS sobre a tabela canônica do CTI (sem duplicar tabelas).

Regra de convivência:
  * colunas canônicas (itype, value, feed_id, confidence, severity, first_seen,
    last_seen, expires_at) são as do modelo de indicador do ORI;
  * metadados próprios do ORI FEEDS usam prefixo `of_` (of_key, of_source,
    of_source_url, of_license, of_tags, of_ingested_at, of_bytes), de modo que
    `ensure_schema` só ACRESCENTA colunas a uma tabela `cti_indicators` já existente;
  * linhas sem `feed_id` (indicadores manuais do CTI) nunca são tocadas.
"""
from __future__ import annotations

import hashlib
import json
import sqlite3
import time
from dataclasses import dataclass, field
from typing import Iterable

from .models import Indicator, SEVERITY_RANK, dedupe_batch, now as _now

SCHEMA_VERSION = 1

CORE_COLUMNS: tuple[tuple[str, str], ...] = (
    ("itype", "TEXT"),
    ("value", "TEXT"),
    ("feed_id", "TEXT"),
    ("confidence", "INTEGER DEFAULT 0"),
    ("severity", "TEXT"),
    ("first_seen", "INTEGER DEFAULT 0"),
    ("last_seen", "INTEGER DEFAULT 0"),
    ("expires_at", "INTEGER DEFAULT 0"),
)

FEED_COLUMNS: tuple[tuple[str, str], ...] = (
    ("of_key", "TEXT"),
    ("of_source", "TEXT"),
    ("of_source_url", "TEXT"),
    ("of_license", "TEXT"),
    ("of_tags", "TEXT"),
    ("of_ingested_at", "INTEGER DEFAULT 0"),
    ("of_bytes", "INTEGER DEFAULT 0"),
)

_DDL_TABLE = """
CREATE TABLE IF NOT EXISTS cti_indicators (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    itype TEXT,
    value TEXT,
    feed_id TEXT,
    confidence INTEGER DEFAULT 0,
    severity TEXT,
    first_seen INTEGER DEFAULT 0,
    last_seen INTEGER DEFAULT 0,
    expires_at INTEGER DEFAULT 0,
    of_key TEXT,
    of_source TEXT,
    of_source_url TEXT,
    of_license TEXT,
    of_tags TEXT,
    of_ingested_at INTEGER DEFAULT 0,
    of_bytes INTEGER DEFAULT 0
)
"""

_DDL_AUX = """
CREATE TABLE IF NOT EXISTS ori_feed_state (
    feed_id TEXT PRIMARY KEY,
    etag TEXT,
    last_modified TEXT,
    last_run_ts INTEGER DEFAULT 0,
    last_success_ts INTEGER DEFAULT 0,
    last_status TEXT,
    last_error TEXT,
    consecutive_failures INTEGER DEFAULT 0,
    cursor TEXT,
    last_counts TEXT,
    bytes_fetched INTEGER DEFAULT 0
);

CREATE TABLE IF NOT EXISTS ori_feed_sources (
    feed_id TEXT PRIMARY KEY,
    name TEXT,
    org TEXT,
    url TEXT,
    terms_url TEXT,
    license TEXT,
    redistribute INTEGER DEFAULT 0,
    attribution TEXT,
    first_seen_ts INTEGER DEFAULT 0,
    last_used_ts INTEGER DEFAULT 0
);

CREATE TABLE IF NOT EXISTS ori_feed_allowlist (
    pattern TEXT PRIMARY KEY,
    kind TEXT,
    note TEXT,
    created_at INTEGER DEFAULT 0
);

CREATE TABLE IF NOT EXISTS ori_feeds_meta (
    key TEXT PRIMARY KEY,
    value TEXT
);
"""

_DDL_INDEXES = (
    "CREATE INDEX IF NOT EXISTS idx_of_cti_feed ON cti_indicators(feed_id)",
    "CREATE INDEX IF NOT EXISTS idx_of_cti_feed_tv ON cti_indicators(feed_id, itype, value)",
    "CREATE INDEX IF NOT EXISTS idx_of_cti_expires ON cti_indicators(expires_at)",
    "CREATE INDEX IF NOT EXISTS idx_of_cti_tv ON cti_indicators(itype, value)",
)

_DDL_VIEW = """
CREATE VIEW IF NOT EXISTS ori_cti_dedup AS
SELECT itype,
       value,
       MAX(confidence)            AS confidence,
       MAX(severity)              AS severity,
       MIN(first_seen)            AS first_seen,
       MAX(last_seen)             AS last_seen,
       MAX(expires_at)            AS expires_at,
       COUNT(DISTINCT feed_id)    AS feed_count,
       GROUP_CONCAT(DISTINCT feed_id) AS feeds,
       GROUP_CONCAT(DISTINCT of_tags) AS tags
FROM cti_indicators
WHERE feed_id IS NOT NULL
GROUP BY itype, value
"""


# --------------------------------------------------------------------------
# estruturas
# --------------------------------------------------------------------------
@dataclass
class UpsertStats:
    inserted: int = 0
    updated: int = 0


@dataclass
class Usage:
    count: int = 0
    bytes: int = 0


@dataclass
class FeedState:
    feed_id: str
    etag: str = ""
    last_modified: str = ""
    last_run_ts: int = 0
    last_success_ts: int = 0
    last_status: str = ""
    last_error: str = ""
    consecutive_failures: int = 0
    cursor: str = ""
    last_counts: dict = field(default_factory=dict)
    bytes_fetched: int = 0


# --------------------------------------------------------------------------
# conexão / schema
# --------------------------------------------------------------------------
def connect(path: str = ":memory:") -> sqlite3.Connection:
    conn = sqlite3.connect(path, timeout=30.0)
    conn.row_factory = sqlite3.Row
    try:
        if path != ":memory:":
            conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA synchronous=NORMAL")
    except sqlite3.Error:
        pass
    return conn


def ensure_schema(conn: sqlite3.Connection) -> None:
    """Cria o que falta e ACRESCENTA colunas ausentes — nunca recria nem apaga."""
    conn.execute(_DDL_TABLE)
    existing = {r[1] for r in conn.execute("PRAGMA table_info(cti_indicators)")}
    for name, decl in CORE_COLUMNS + FEED_COLUMNS:
        if name not in existing:
            conn.execute(f"ALTER TABLE cti_indicators ADD COLUMN {name} {decl}")
    for stmt in _DDL_INDEXES:
        conn.execute(stmt)
    try:
        conn.execute(
            "CREATE UNIQUE INDEX IF NOT EXISTS uq_of_cti_feed_value "
            "ON cti_indicators(feed_id, itype, value) "
            "WHERE feed_id IS NOT NULL AND of_key IS NOT NULL"
        )
    except sqlite3.Error:
        # tabela pré-existente com dados legados: seguimos sem o índice único
        pass
    conn.executescript(_DDL_AUX)
    conn.execute(_DDL_VIEW)
    conn.execute(
        "INSERT INTO ori_feeds_meta(key, value) VALUES('schema_version', ?) "
        "ON CONFLICT(key) DO UPDATE SET value=excluded.value",
        (str(SCHEMA_VERSION),),
    )
    conn.commit()


# --------------------------------------------------------------------------
# indicadores
# --------------------------------------------------------------------------
def row_key(ind: Indicator) -> str:
    """Chave de linha do ORI FEEDS: hash(feed_id|tipo|valor)."""
    return hashlib.sha256(f"{ind.feed_id}|{ind.itype}|{ind.value}".encode("utf-8")).hexdigest()[:32]


_INSERT_SQL = """
INSERT INTO cti_indicators
    (itype, value, feed_id, confidence, severity, first_seen, last_seen, expires_at,
     of_key, of_source, of_source_url, of_license, of_tags, of_ingested_at, of_bytes)
VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
"""

_UPDATE_SQL = """
UPDATE cti_indicators
   SET confidence=?, severity=?, first_seen=?, last_seen=?, expires_at=?,
       of_tags=?, of_ingested_at=?, of_bytes=?
 WHERE of_key=?
"""


def _insert_params(key: str, ind: Indicator) -> tuple:
    return (
        ind.itype, ind.value, ind.feed_id, ind.confidence, ind.severity,
        ind.first_seen, ind.last_seen, ind.expires_at,
        key, ind.source, ind.source_url, ind.license, ",".join(ind.tags),
        ind.ingested_at, ind.row_bytes(),
    )


def _update_params(key: str, ind: Indicator) -> tuple:
    return (
        ind.confidence, ind.severity, ind.first_seen, ind.last_seen, ind.expires_at,
        ",".join(ind.tags), ind.ingested_at, ind.row_bytes(), key,
    )


def _dedupe_rows(items: Iterable[Indicator]) -> list[Indicator]:
    """Dedupe por chave de linha, mantendo o registro mais forte."""
    best: dict[str, Indicator] = {}
    for ind in items:
        k = row_key(ind)
        cur = best.get(k)
        if cur is None:
            best[k] = ind
            continue
        best[k] = _merge_two(cur, ind)
    return list(best.values())


def _merge_two(a: Indicator, b: Indicator) -> Indicator:
    severity = a.severity if SEVERITY_RANK.get(a.severity, 0) >= SEVERITY_RANK.get(b.severity, 0) else b.severity
    return Indicator(
        itype=a.itype, value=a.value, feed_id=a.feed_id,
        confidence=max(a.confidence, b.confidence),
        severity=severity,
        ttl_days=max(a.ttl_days, b.ttl_days),
        first_seen=min(a.first_seen, b.first_seen),
        last_seen=max(a.last_seen, b.last_seen),
        expires_at=max(a.expires_at, b.expires_at),
        source=a.source, source_url=a.source_url, license=a.license,
        tags=tuple(sorted(set(a.tags) | set(b.tags))),
        ingested_at=max(a.ingested_at, b.ingested_at),
    )


def _existing(conn: sqlite3.Connection, keys: list[str]) -> dict[str, sqlite3.Row]:
    found: dict[str, sqlite3.Row] = {}
    for start in range(0, len(keys), 400):
        chunk = keys[start:start + 400]
        marks = ",".join("?" * len(chunk))
        sql = (f"SELECT of_key, itype, value, feed_id, confidence, severity, first_seen,"
               f" last_seen, expires_at, of_tags FROM cti_indicators WHERE of_key IN ({marks})")
        for row in conn.execute(sql, chunk):
            found[row["of_key"]] = row
    return found


def upsert_indicators(conn: sqlite3.Connection, items: Iterable[Indicator],
                      now: int | None = None) -> UpsertStats:
    items = _dedupe_rows(list(items))
    stats = UpsertStats()
    if not items:
        return stats
    existing = _existing(conn, [row_key(i) for i in items])
    to_insert: list[tuple] = []
    to_update: list[tuple] = []
    for ind in items:
        key = row_key(ind)
        row = existing.get(key)
        if row is None:
            to_insert.append(_insert_params(key, ind))
            stats.inserted += 1
        else:
            merged = _merge_row(row, ind)
            to_update.append(_update_params(key, merged))
            stats.updated += 1
    with conn:
        if to_insert:
            conn.executemany(_INSERT_SQL, to_insert)
        if to_update:
            conn.executemany(_UPDATE_SQL, to_update)
    return stats


def _merge_row(row: sqlite3.Row, ind: Indicator) -> Indicator:
    cur_tags = {t for t in (row["of_tags"] or "").split(",") if t}
    severity = (ind.severity
                if SEVERITY_RANK.get(ind.severity, 0) >= SEVERITY_RANK.get(row["severity"] or "", 0)
                else (row["severity"] or ind.severity))
    return Indicator(
        itype=ind.itype, value=ind.value, feed_id=ind.feed_id,
        confidence=max(int(row["confidence"] or 0), ind.confidence),
        severity=severity,
        ttl_days=ind.ttl_days,
        first_seen=min(int(row["first_seen"] or ind.first_seen), ind.first_seen),
        last_seen=max(int(row["last_seen"] or 0), ind.last_seen),
        expires_at=max(int(row["expires_at"] or 0), ind.expires_at),
        source=ind.source, source_url=ind.source_url, license=ind.license,
        tags=tuple(sorted(cur_tags | set(ind.tags))),
        ingested_at=ind.ingested_at,
    )


def expire(conn: sqlite3.Connection, now: int | None = None) -> int:
    """Remove indicadores expirados por TTL (só linhas do ORI FEEDS)."""
    now = _now() if now is None else int(now)
    with conn:
        cur = conn.execute(
            "DELETE FROM cti_indicators WHERE feed_id IS NOT NULL "
            "AND expires_at > 0 AND expires_at < ?", (now,))
    return cur.rowcount


# --------------------------------------------------------------------------
# uso de disco
# --------------------------------------------------------------------------
def usage_by_feed(conn: sqlite3.Connection) -> dict[str, Usage]:
    sql = ("SELECT feed_id, COUNT(*) AS n, COALESCE(SUM(of_bytes), 0) AS b "
           "FROM cti_indicators WHERE feed_id IS NOT NULL GROUP BY feed_id")
    return {r["feed_id"]: Usage(count=int(r["n"]), bytes=int(r["b"]))
            for r in conn.execute(sql)}


def total_usage(conn: sqlite3.Connection) -> Usage:
    row = conn.execute(
        "SELECT COUNT(*) AS n, COALESCE(SUM(of_bytes), 0) AS b "
        "FROM cti_indicators WHERE feed_id IS NOT NULL").fetchone()
    return Usage(count=int(row["n"]), bytes=int(row["b"]))


def delete_feed(conn: sqlite3.Connection, feed_id: str) -> int:
    with conn:
        cur = conn.execute("DELETE FROM cti_indicators WHERE feed_id = ?", (feed_id,))
    return cur.rowcount


def delete_feed_oldest(conn: sqlite3.Connection, feed_id: str, max_rows: int) -> int:
    """Remove as linhas menos valiosas do feed (menor confiança, mais antigas)."""
    if max_rows <= 0:
        return 0
    with conn:
        cur = conn.execute(
            """DELETE FROM cti_indicators WHERE rowid IN (
                   SELECT rowid FROM cti_indicators
                   WHERE feed_id = ?
                   ORDER BY confidence ASC, last_seen ASC, expires_at ASC
                   LIMIT ?)""",
            (feed_id, int(max_rows)))
    return cur.rowcount


# --------------------------------------------------------------------------
# estado de sincronização
# --------------------------------------------------------------------------
def get_state(conn: sqlite3.Connection, feed_id: str) -> FeedState:
    row = conn.execute("SELECT * FROM ori_feed_state WHERE feed_id = ?", (feed_id,)).fetchone()
    if row is None:
        return FeedState(feed_id=feed_id)
    counts = {}
    if row["last_counts"]:
        try:
            counts = json.loads(row["last_counts"])
        except json.JSONDecodeError:
            counts = {}
    return FeedState(
        feed_id=feed_id,
        etag=row["etag"] or "",
        last_modified=row["last_modified"] or "",
        last_run_ts=int(row["last_run_ts"] or 0),
        last_success_ts=int(row["last_success_ts"] or 0),
        last_status=row["last_status"] or "",
        last_error=row["last_error"] or "",
        consecutive_failures=int(row["consecutive_failures"] or 0),
        cursor=row["cursor"] or "",
        last_counts=counts,
        bytes_fetched=int(row["bytes_fetched"] or 0),
    )


def save_state(conn: sqlite3.Connection, state: FeedState) -> None:
    with conn:
        conn.execute(
            """INSERT INTO ori_feed_state
               (feed_id, etag, last_modified, last_run_ts, last_success_ts, last_status,
                last_error, consecutive_failures, cursor, last_counts, bytes_fetched)
               VALUES (?,?,?,?,?,?,?,?,?,?,?)
               ON CONFLICT(feed_id) DO UPDATE SET
                 etag=excluded.etag, last_modified=excluded.last_modified,
                 last_run_ts=excluded.last_run_ts, last_success_ts=excluded.last_success_ts,
                 last_status=excluded.last_status, last_error=excluded.last_error,
                 consecutive_failures=excluded.consecutive_failures,
                 cursor=excluded.cursor, last_counts=excluded.last_counts,
                 bytes_fetched=excluded.bytes_fetched""",
            (state.feed_id, state.etag, state.last_modified, state.last_run_ts,
             state.last_success_ts, state.last_status, state.last_error,
             state.consecutive_failures, state.cursor,
             json.dumps(state.last_counts, ensure_ascii=False), state.bytes_fetched))


def all_states(conn: sqlite3.Connection) -> list[FeedState]:
    return [get_state(conn, r["feed_id"])
            for r in conn.execute("SELECT feed_id FROM ori_feed_state ORDER BY feed_id")]


# --------------------------------------------------------------------------
# proveniência / atribuição
# --------------------------------------------------------------------------
def register_sources(conn: sqlite3.Connection, feeds: Iterable, ts: int | None = None) -> int:
    ts = _now() if ts is None else int(ts)
    n = 0
    with conn:
        for feed in feeds:
            attribution = f"{feed.name} — {feed.org} — licença: {feed.license}"
            conn.execute(
                """INSERT INTO ori_feed_sources
                   (feed_id, name, org, url, terms_url, license, redistribute,
                    attribution, first_seen_ts, last_used_ts)
                   VALUES (?,?,?,?,?,?,?,?,?,?)
                   ON CONFLICT(feed_id) DO UPDATE SET
                     name=excluded.name, org=excluded.org, url=excluded.url,
                     terms_url=excluded.terms_url, license=excluded.license,
                     redistribute=excluded.redistribute, attribution=excluded.attribution""",
                (feed.feed_id, feed.name, feed.org, feed.url, feed.terms_url,
                 feed.license, int(bool(feed.redistribute)), attribution, ts, ts))
            n += 1
    return n


def mark_used(conn: sqlite3.Connection, feed_id: str, ts: int | None = None) -> None:
    ts = _now() if ts is None else int(ts)
    with conn:
        conn.execute("UPDATE ori_feed_sources SET last_used_ts = ? WHERE feed_id = ?", (ts, feed_id))


def sources(conn: sqlite3.Connection) -> list[sqlite3.Row]:
    return list(conn.execute("SELECT * FROM ori_feed_sources ORDER BY feed_id"))


# --------------------------------------------------------------------------
# allowlist persistente
# --------------------------------------------------------------------------
def allowlist_add(conn: sqlite3.Connection, pattern: str, note: str = "",
                  ts: int | None = None) -> bool:
    ts = _now() if ts is None else int(ts)
    kind = ("regex" if pattern.startswith("re:") else
            "suffix" if pattern.startswith("*.") else
            "network" if "/" in pattern else "exact")
    with conn:
        cur = conn.execute(
            "INSERT OR IGNORE INTO ori_feed_allowlist(pattern, kind, note, created_at) VALUES (?,?,?,?)",
            (pattern.strip(), kind, note, ts))
    return cur.rowcount > 0


def allowlist_remove(conn: sqlite3.Connection, pattern: str) -> bool:
    with conn:
        cur = conn.execute("DELETE FROM ori_feed_allowlist WHERE pattern = ?", (pattern.strip(),))
    return cur.rowcount > 0


def allowlist_patterns(conn: sqlite3.Connection) -> list[str]:
    return [r["pattern"] for r in conn.execute(
        "SELECT pattern FROM ori_feed_allowlist ORDER BY pattern")]


# --------------------------------------------------------------------------
# consultas / exportação
# --------------------------------------------------------------------------
def find(conn: sqlite3.Connection, value: str | None = None, itype: str | None = None,
         feed_id: str | None = None, limit: int = 200) -> list[sqlite3.Row]:
    sql = ["SELECT * FROM cti_indicators WHERE feed_id IS NOT NULL"]
    params: list = []
    if value is not None:
        sql.append("AND value = ?")
        params.append(value)
    if itype:
        sql.append("AND itype = ?")
        params.append(itype)
    if feed_id:
        sql.append("AND feed_id = ?")
        params.append(feed_id)
    sql.append("ORDER BY confidence DESC, last_seen DESC LIMIT ?")
    params.append(int(limit))
    return list(conn.execute(" ".join(sql), params))


def dedup_view(conn: sqlite3.Connection, limit: int = 200) -> list[sqlite3.Row]:
    return list(conn.execute(
        "SELECT * FROM ori_cti_dedup ORDER BY confidence DESC, last_seen DESC LIMIT ?",
        (int(limit),)))


def export_rows(conn: sqlite3.Connection, feed_id: str | None = None,
                itype: str | None = None, limit: int = 1000) -> list[sqlite3.Row]:
    return find(conn, itype=itype, feed_id=feed_id, limit=limit)