# ori_dfir/timeline.py
"""Super-timeline do caso: fusao, UTC, deduplicacao (feita na insercao) e filtros."""
from __future__ import annotations

import csv
import io

from .timeutil import parse_timestamp


def _bound(value: str) -> str:
    ts_utc, _ = parse_timestamp(value, 0)
    return ts_utc


def build_super_timeline(store, *, tenant_id, case_id, actor, start_utc=None, end_utc=None,
                         entity=None, source_type=None, action_prefix=None, limit=None):
    store.authorize(case_id, actor, "timeline.read")
    store.get_case(tenant_id, case_id)
    sql = "SELECT * FROM events WHERE case_id = ?"
    params: list = [case_id]
    if start_utc:
        sql += " AND timestamp_utc >= ?"
        params.append(_bound(start_utc))
    if end_utc:
        sql += " AND timestamp_utc <= ?"
        params.append(_bound(end_utc))
    if entity:
        sql += " AND LOWER(entity) = LOWER(?)"
        params.append(entity)
    if source_type:
        sql += " AND source_type = ?"
        params.append(source_type)
    if action_prefix:
        sql += " AND action LIKE ?"
        params.append(f"{action_prefix}%")
    sql += " ORDER BY timestamp_utc, id"
    if limit:
        sql += " LIMIT ?"
        params.append(int(limit))
    rows = store.conn.execute(sql, params).fetchall()
    return [dict(r) for r in rows]


def timeline_to_csv(rows) -> str:
    buf = io.StringIO()
    fields = ["timestamp_utc", "timestamp_raw", "tz_offset_minutes", "source_type",
              "entity", "action", "description", "evidence_id", "artifact_id", "raw_ref"]
    writer = csv.DictWriter(buf, fieldnames=fields, extrasaction="ignore")
    writer.writeheader()
    for row in rows:
        writer.writerow(row)
    return buf.getvalue()


def timeline_stats(rows) -> dict:
    if not rows:
        return {"count": 0, "first_utc": None, "last_utc": None, "sources": {}}
    sources: dict = {}
    for row in rows:
        sources[row["source_type"]] = sources.get(row["source_type"], 0) + 1
    return {
        "count": len(rows),
        "first_utc": rows[0]["timestamp_utc"],
        "last_utc": rows[-1]["timestamp_utc"],
        "sources": sources,
    }