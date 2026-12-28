"""Utilidades compartilhadas pelos renderizadores."""
from __future__ import annotations

from datetime import date, datetime
from typing import Any

CONTENT_TYPE_BY_FORMAT = {}


def cell_text(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (datetime, date)):
        return value.isoformat()
    if isinstance(value, float):
        return f"{value:g}" if value == int(value) else f"{value:.4f}".rstrip("0").rstrip(".")
    return str(value)


def truncate(text: str, limit: int) -> str:
    if limit <= 0:
        return ""
    if len(text) <= limit:
        return text
    if limit <= 2:
        return text[:limit]
    return text[:limit - 2] + ".."


def wrap_text(text: str, width: int) -> list:
    lines = []
    for paragraph in str(text).split("\n"):
        if width <= 0:
            lines.append(paragraph)
            continue
        rest = paragraph
        while len(rest) > width:
            lines.append(rest[:width])
            rest = rest[width:]
        lines.append(rest)
    return lines


def col_widths(columns, rows, max_col: int = 32, min_col: int = 6) -> list:
    widths = []
    for col in columns:
        width = len(col.label)
        for row in rows:
            width = max(width, len(cell_text(row.get(col.name))))
        widths.append(min(max_col, max(min_col, width)))
    return widths