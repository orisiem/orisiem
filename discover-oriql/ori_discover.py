
"""ORI SIEM — servico DISCOVER (ori_discover.py).

Camada entre a interface e o motor ORIQL: paginacao, ordenacao, colunas
configuraveis, histograma por tempo (UTC), exportacao CSV e isolamento
obrigatorio por tenant_id.
"""
from __future__ import annotations

import csv
import io
import json
import math
import time

import oriql
from ori_schema import DEFAULT_DISCOVER_COLUMNS

_NICE = [1, 5, 10, 15, 30, 60, 120, 300, 600, 900, 1800, 3600, 7200, 10800, 21600, 43200, 86400, 604800]


def _nice_interval(seconds):
    for v in _NICE:
        if v >= seconds:
            return v
    return _NICE[-1]


def _parse_sort(sort):
    desc = False
    s = str(sort).strip()
    if s.startswith("-"):
        desc, s = True, s[1:]
    if ":" in s:
        f, d = s.split(":", 1)
        s = f
        desc = d.strip().lower() in ("desc", "-1", "descending")
    return [(s.strip(), desc)]


def build_histogram(rows, time_from=None, time_to=None, buckets=48):
    stamps = []
    for r in rows:
        b = r.get("_bucket") if isinstance(r, dict) else None
        if isinstance(b, (int, float)):
            stamps.append(float(b))
            continue
        ts = oriql.parse_timestamp(oriql._get(r, "@timestamp")) if isinstance(r, dict) else None
        if ts is None and isinstance(r, dict):
            ts = oriql.parse_timestamp(r.get("_time"))
        if ts is not None:
            stamps.append(ts.timestamp())
    if not stamps:
        return [], None
    start = time_from.timestamp() if time_from is not None else min(stamps)
    end = time_to.timestamp() if time_to is not None else max(stamps) + 1
    if end <= start:
        end = start + 1
    interval = _nice_interval(max(1, math.ceil((end - start) / max(1, int(buckets)))))
    counts = {}
    for s in stamps:
        k = int(s) // interval
        counts[k] = counts.get(k, 0) + 1
    out = []
    cur = int(start) // interval * interval
    while cur < end:
        out.append({"start": oriql.iso_utc(cur), "count": counts.get(cur // interval, 0)})
        cur += interval
    return out, interval


def _resolve_columns(columns, rows, is_agg, page_rows):
    if columns:
        return list(columns)
    if is_agg:
        base = page_rows or rows
        if base:
            return list(base[0].keys())
        return []
    return list(DEFAULT_DISCOVER_COLUMNS)


def _aggregation(stages):
    return any(isinstance(s, (oriql.StatsStage, oriql.TimechartStage, oriql.TopStage)) for s in stages)


def search(events, *, query="*", tenant_id, time_from=None, time_to=None,
           page=1, page_size=25, sort=None, columns=None,
           histogram_buckets=48, strict_fields=True, known_fields=None):
    t0 = time.perf_counter()
    tf = oriql.parse_time(time_from) if time_from else None
    tt = oriql.parse_time(time_to) if time_to else None

    compiled = oriql.parse_query(query or "*", strict=strict_fields, known_fields=known_fields)
    is_agg = _aggregation(compiled.stages)
    res = oriql.run_query(compiled, events, tenant_id=tenant_id, time_from=tf, time_to=tt)

    rows = res.rows
    if sort and not is_agg:
        rows = oriql.sort_rows(rows, _parse_sort(sort))

    total = len(rows)
    page = max(1, int(page or 1))
    page_size = min(1000, max(1, int(page_size or 25)))
    start = (page - 1) * page_size
    page_rows = rows[start:start + page_size]

    hist, interval = build_histogram(rows, tf, tt, histogram_buckets)
    cols = _resolve_columns(columns, rows, is_agg, page_rows)

    return {
        "query": compiled.text,
        "is_aggregation": is_agg,
        "tenant_id": str(tenant_id),
        "total": total,
        "page": page,
        "page_size": page_size,
        "pages": max(1, math.ceil(total / page_size)) if total else 1,
        "rows": page_rows,
        "columns": cols,
        "histogram": hist,
        "histogram_interval_seconds": interval,
        "matched_events": res.matched_events,
        "took_ms": round((time.perf_counter() - t0) * 1000, 2),
        "warnings": res.warnings,
    }


def collect(events, *, query="*", tenant_id, time_from=None, time_to=None,
            sort=None, limit=50000, strict_fields=True):
    """Retorna todas as linhas (para exportacao), sem paginacao."""
    tf = oriql.parse_time(time_from) if time_from else None
    tt = oriql.parse_time(time_to) if time_to else None
    compiled = oriql.parse_query(query or "*", strict=strict_fields)
    is_agg = _aggregation(compiled.stages)
    res = oriql.run_query(compiled, events, tenant_id=tenant_id, time_from=tf, time_to=tt)
    rows = res.rows
    if sort and not is_agg:
        rows = oriql.sort_rows(rows, _parse_sort(sort))
    return rows[:limit]


def _csv_value(v):
    if v is None:
        return ""
    if isinstance(v, (list, dict)):
        return json.dumps(v, ensure_ascii=False)
    return v


def export_csv(rows, columns):
    buf = io.StringIO()
    writer = csv.writer(buf, lineterminator="\n")
    writer.writerow(columns)
    for r in rows:
        writer.writerow([_csv_value(oriql._get(r, c)) for c in columns])
    return buf.getvalue()
