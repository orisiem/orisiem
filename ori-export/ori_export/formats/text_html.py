"""Renderizadores TXT e HTML pronto para impressão/PDF."""
from __future__ import annotations

from html import escape
from typing import Any, Dict

from .common import cell_text, col_widths, truncate, wrap_text
from .imaging import chart_svg

RULE = "=" * 100


def render_txt(columns, rows, meta: Dict[str, Any]) -> bytes:
    title = meta.get("title") or "Exportação ORI SIEM"
    prov_text = meta.get("provenance_text") or ""
    widths = col_widths(columns, rows, max_col=32, min_col=6)

    lines = [RULE, truncate(title, 100)]
    lines.extend(wrap_text(prov_text, 100))
    lines.append(RULE)

    header = "  ".join(col.label.ljust(width) for col, width in zip(columns, widths))
    lines.append(header.rstrip())
    lines.append("-" * min(100, len(header)))
    for row in rows:
        cells = [truncate(cell_text(row.get(col.name)), width).ljust(width)
                 for col, width in zip(columns, widths)]
        lines.append("  ".join(cells).rstrip())
    lines.append(RULE)
    lines.append(f"{len(rows)} linha(s) exportada(s). Fim do arquivo.")
    return ("\n".join(lines) + "\n").encode("utf-8")


CSS = """
:root { color-scheme: light; }
* { box-sizing: border-box; }
body { font-family: "Segoe UI", Roboto, Helvetica, Arial, sans-serif; margin: 32px; color: #0b1b2b; }
header { border-bottom: 3px solid #1f3a5f; padding-bottom: 12px; margin-bottom: 20px; }
h1 { font-size: 20px; margin: 0 0 6px 0; color: #10233d; }
.meta { font-size: 11px; color: #5b6b7c; line-height: 1.5; white-space: pre-wrap; }
table { border-collapse: collapse; width: 100%; font-size: 12px; }
thead th { background: #1f3a5f; color: #fff; text-align: left; padding: 6px 8px; }
tbody td { padding: 5px 8px; border-bottom: 1px solid #e3e9ef; vertical-align: top; }
tbody tr:nth-child(even) { background: #f4f6f8; }
footer { margin-top: 24px; font-size: 11px; color: #5b6b7c; border-top: 1px solid #e3e9ef; padding-top: 10px; }
figure { margin: 0 0 20px 0; }
@media print {
  body { margin: 12mm; }
  thead th { -webkit-print-color-adjust: exact; print-color-adjust: exact; }
  tr { page-break-inside: avoid; }
  h1 { page-break-after: avoid; }
}
"""


def render_html(columns, rows, meta: Dict[str, Any]) -> bytes:
    title = meta.get("title") or "Exportação ORI SIEM"
    prov_text = meta.get("provenance_text") or ""
    parts = ["<!DOCTYPE html>", '<html lang="pt-BR"><head><meta charset="utf-8">',
             "<title>" + escape(title) + "</title>", f"<style>{CSS}</style></head><body>",
             "<header>", f"<h1>{escape(title)}</h1>",
             f'<div class="meta">{escape(prov_text)}</div>', "</header>"]

    chart = meta.get("chart")
    if chart:
        parts.append("<figure>" + chart_svg(
            title=chart.get("title") or title,
            subtitle_lines=[],
            labels=list(chart.get("labels") or []),
            values=list(chart.get("values") or []),
            options={"scale": 2},
            metadata=None,
        ).decode("utf-8") + "</figure>")

    parts.append("<table><thead><tr>")
    parts.extend(f"<th>{escape(col.label)}</th>" for col in columns)
    parts.append("</tr></thead><tbody>")
    for row in rows:
        parts.append("<tr>")
        for col in columns:
            parts.append(f"<td>{escape(cell_text(row.get(col.name)))}</td>")
        parts.append("</tr>")
    parts.append("</tbody></table>")
    parts.append(f"<footer>{len(rows)} linha(s) exportada(s). "
                 "Documento gerado pelo ORI SIEM — use Imprimir &gt; Salvar como PDF.</footer>")
    parts.append("</body></html>")
    return "".join(parts).encode("utf-8")