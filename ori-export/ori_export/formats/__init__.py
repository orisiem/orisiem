"""Despacho de renderização por formato."""
from __future__ import annotations

from typing import Any, Dict

from ..models import FORMATS, ExportError
from .csv_json import render_csv, render_json, render_jsonl
from .imaging import chart_png, chart_svg, table_png, table_svg
from .text_html import render_html, render_txt
from .xlsx import render_xlsx


def render(fmt: str, columns, rows, meta: Dict[str, Any]) -> bytes:
    fmt = (fmt or "").lower()
    if fmt not in FORMATS:
        raise ExportError("unsupported_format", f"Formato não suportado: '{fmt}'.")

    if fmt == "csv":
        return render_csv(columns, rows, meta)
    if fmt == "json":
        return render_json(columns, rows, meta)
    if fmt == "jsonl":
        return render_jsonl(columns, rows, meta)
    if fmt == "txt":
        return render_txt(columns, rows, meta)
    if fmt == "html":
        return render_html(columns, rows, meta)
    if fmt == "xlsx":
        return render_xlsx(columns, rows, meta)

    # svg / png
    options = dict(meta.get("options") or {})
    metadata = meta.get("provenance_json")
    title = meta.get("title") or "Exportação ORI SIEM"
    subtitle = [line for line in (meta.get("provenance_text") or "").split("\n") if line.strip()]
    chart = meta.get("chart")
    if chart and chart.get("labels") is not None:
        labels = list(chart.get("labels"))
        values = [float(value or 0) for value in chart.get("values") or []]
        chart_title = chart.get("title") or title
        if fmt == "svg":
            return chart_svg(chart_title, subtitle, labels, values, options, metadata)
        return chart_png(chart_title, subtitle, labels, values, options, metadata)

    if fmt == "svg":
        return table_svg(title, subtitle, columns, rows, options, metadata)
    return table_png(title, subtitle, columns, rows, options, metadata)