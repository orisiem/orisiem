"""ORI Discover - exploracao de eventos, histograma, paginacao, ordenacao e exportacao."""
import csv
import io
import json
import math
import time

from ori_schema import DEFAULT_COLUMNS, FIELDS, get_field
from oriql import (
    MAX_BUCKETS, NotFoundError, ValidationError, checked_range, compile_query,
    csv_value, event_timestamp, format_event, from_epoch_ms, pick_interval,
    scan_store,
)

MAX_PAGE_SIZE = 200
MAX_EXPORT_ROWS = 20000


def columns_catalog():
    return [{"name": f.name, "label": f.label, "type": f.type, "searchable": f.searchable,
             "sortable": f.sortable, "aggregatable": f.aggregatable}
            for f in FIELDS if f.name != "tenant_id"]


def resolve_columns(columns):
    if not columns:
        return list(DEFAULT_COLUMNS)
    out = []
    for c in columns:
        f = get_field(c)
        if f is None:
            raise ValidationError("Coluna desconhecida '%s'." % c)
        if f.name == "tenant_id":
            raise ValidationError("A coluna 'tenant_id' nao pode ser exibida.")
        if f.name not in out:
            out.append(f.name)
    return out


def histogram(events, start_ms, end_ms, interval_ms=None):
    """Histograma em UTC. A soma dos buckets e o campo 'total' fecham com os eventos recebidos."""
    start_ms, end_ms = checked_range(start_ms, end_ms)
    iv = int(interval_ms) if interval_ms else pick_interval(end_ms - start_ms)
    if iv <= 0:
        raise ValidationError("Intervalo do histograma invalido.")
    first = start_ms - (start_ms % iv)
    n = max(1, (end_ms - first + iv - 1) // iv)
    if n > MAX_BUCKETS:
        raise ValidationError("O intervalo gera %d buckets (maximo %d)." % (n, MAX_BUCKETS))
    counts = [0] * n
    total = 0
    for e in events:
        ts = event_timestamp(e)
        if ts is None:
            continue
        idx = (ts - first) // iv
        if idx < 0:
            idx = 0
        elif idx >= n:
            idx = n - 1
        counts[idx] += 1
        total += 1
    buckets = [{"start_ms": first + i * iv, "start": from_epoch_ms(first + i * iv), "count": counts[i]}
               for i in range(n)]
    return {"interval_ms": iv, "from_ms": start_ms, "to_ms": end_ms,
            "total": total, "buckets": buckets}


build_histogram = histogram


def _sort_value(v):
    if isinstance(v, str):
        return v.casefold()
    return v


def search(store, tenant_id, start_ms=None, end_ms=None, query="", columns=None,
           page=1, page_size=50, sort="timestamp", order="desc", q=None):
    t0 = time.perf_counter()
    if q is not None and not query:
        query = q
    if not tenant_id:
        raise ValidationError("tenant_id e obrigatorio.")
    start_ms, end_ms = checked_range(start_ms, end_ms)
    cols = resolve_columns(columns)
    sf = get_field(sort or "timestamp")
    if sf is None or sf.name == "tenant_id":
        raise ValidationError("Ordenacao invalida: campo '%s' nao existe." % sort)
    if not sf.sortable:
        raise ValidationError("O campo '%s' nao permite ordenacao." % sf.name)
    order = str(order or "desc").lower()
    if order not in ("asc", "desc"):
        raise ValidationError("Ordem de ordenacao invalida: use asc ou desc.")
    try:
        page = int(page)
        page_size = int(page_size)
    except (TypeError, ValueError):
        raise ValidationError("Paginacao invalida: page e page_size devem ser inteiros.")
    if page < 1:
        raise ValidationError("page deve ser maior ou igual a 1.")
    if page_size < 1 or page_size > MAX_PAGE_SIZE:
        raise ValidationError("page_size deve estar entre 1 e %d." % MAX_PAGE_SIZE)
    compiled = compile_query(query)
    matched = scan_store(store, tenant_id, start_ms, end_ms, compiled.predicate)
    total = len(matched)
    hist = histogram(matched, start_ms, end_ms)
    sname = sf.name
    if sname == "timestamp":
        ordered = list(reversed(matched)) if order == "desc" else matched
    else:
        present = [e for e in matched if e.get(sname) is not None]
        missing = [e for e in matched if e.get(sname) is None]
        present.sort(key=lambda e: _sort_value(e.get(sname)), reverse=(order == "desc"))
        ordered = present + missing
    offset = (page - 1) * page_size
    rows = [format_event(e, cols) for e in ordered[offset: offset + page_size]]
    return {"total": total, "page": page, "page_size": page_size,
            "pages": int(math.ceil(total / page_size)) if total else 0,
            "columns": cols, "rows": rows, "histogram": hist,
            "query": compiled.text,
            "took_ms": round((time.perf_counter() - t0) * 1000, 2)}


discover = search


def expand(store, tenant_id, event_id):
    if not tenant_id or not event_id:
        raise ValidationError("tenant_id e event_id sao obrigatorios.")
    get = getattr(store, "get", None)
    ev = get(tenant_id, event_id) if callable(get) else None
    if ev is None:
        raise NotFoundError("Evento nao encontrado.")
    out = format_event(ev)
    out["attributes"] = ev.get("attributes") or {}
    return out


def export(store, tenant_id, start_ms, end_ms, query="", columns=None, fmt="csv",
           max_rows=MAX_EXPORT_ROWS, q=None):
    if q is not None and not query:
        query = q
    if not tenant_id:
        raise ValidationError("tenant_id e obrigatorio.")
    start_ms, end_ms = checked_range(start_ms, end_ms)
    cols = resolve_columns(columns)
    fmt = str(fmt or "csv").lower()
    if fmt not in ("csv", "json"):
        raise ValidationError("Formato de exportacao nao suportado: use csv ou json.")
    try:
        max_rows = max(1, min(int(max_rows), MAX_EXPORT_ROWS))
    except (TypeError, ValueError):
        raise ValidationError("max_rows invalido.")
    compiled = compile_query(query)
    matched = scan_store(store, tenant_id, start_ms, end_ms, compiled.predicate)
    matched = list(reversed(matched))
    total = len(matched)
    rows = [format_event(e, cols) for e in matched[:max_rows]]
    stamp = time.strftime("%Y%m%d-%H%M%S", time.gmtime())
    truncated = total > len(rows)
    if fmt == "json":
        payload = {"total": total, "exported": len(rows), "truncated": truncated, "rows": rows}
        return {"content_type": "application/json; charset=utf-8",
                "filename": "ori-discover-%s.json" % stamp,
                "content": json.dumps(payload, ensure_ascii=False, indent=1),
                "truncated": truncated, "exported": len(rows)}
    buf = io.StringIO()
    w = csv.DictWriter(buf, fieldnames=cols, extrasaction="ignore", lineterminator="\n")
    w.writeheader()
    for r in rows:
        w.writerow({c: csv_value(r.get(c)) for c in cols})
    return {"content_type": "text/csv; charset=utf-8",
            "filename": "ori-discover-%s.csv" % stamp,
            "content": buf.getvalue(), "truncated": truncated, "exported": len(rows)}


class DiscoverService:
    def __init__(self, store):
        self.store = store

    def columns_catalog(self):
        return columns_catalog()

    def search(self, tenant_id, start_ms=None, end_ms=None, **kwargs):
        return search(self.store, tenant_id, start_ms, end_ms, **kwargs)

    def histogram(self, events, start_ms, end_ms, interval_ms=None):
        return histogram(events, start_ms, end_ms, interval_ms)

    def expand(self, tenant_id, event_id):
        return expand(self.store, tenant_id, event_id)

    def export(self, tenant_id, start_ms, end_ms, **kwargs):
        return export(self.store, tenant_id, start_ms, end_ms, **kwargs)