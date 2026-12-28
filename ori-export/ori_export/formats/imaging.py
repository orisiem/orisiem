"""Geração de imagens (SVG e PNG) sem dependências externas.

Inclui: fonte bitmap 5x7 embutida, canvas RGB e encoder PNG próprio
(zlib + CRC32) e layout compartilhado entre SVG e PNG.
"""
from __future__ import annotations

import json
import struct
import zlib
from typing import Any, Dict, List, Optional, Sequence, Tuple
from xml.sax.saxutils import escape

from .common import cell_text, truncate

# --------------------------------------------------------------------------- #
# Fonte bitmap 5x7 (colunas calculadas a partir das linhas '#')
# --------------------------------------------------------------------------- #
_GLYPH_ROWS = {
    "0": (".###.", "#...#", "#..##", "#.#.#", "##..#", "#...#", ".###."),
    "1": ("..#..", ".##..", "..#..", "..#..", "..#..", "..#..", ".###."),
    "2": (".###.", "#...#", "....#", "...#.", "..#..", ".#...", "#####"),
    "3": (".###.", "#...#", "....#", "..##.", "....#", "#...#", ".###."),
    "4": ("...#.", "..##.", ".#.#.", "#..#.", "#####", "...#.", "...#."),
    "5": ("#####", "#....", "####.", "....#", "....#", "#...#", ".###."),
    "6": ("..##.", ".#...", "#....", "####.", "#...#", "#...#", ".###."),
    "7": ("#####", "....#", "...#.", "..#..", ".#...", ".#...", ".#..."),
    "8": (".###.", "#...#", "#...#", ".###.", "#...#", "#...#", ".###."),
    "9": (".###.", "#...#", "#...#", ".####", "....#", "...#.", ".##.."),
    "A": (".###.", "#...#", "#...#", "#####", "#...#", "#...#", "#...#"),
    "B": ("####.", "#...#", "#...#", "####.", "#...#", "#...#", "####."),
    "C": (".###.", "#...#", "#....", "#....", "#....", "#...#", ".###."),
    "D": ("####.", "#...#", "#...#", "#...#", "#...#", "#...#", "####."),
    "E": ("#####", "#....", "#....", "####.", "#....", "#....", "#####"),
    "F": ("#####", "#....", "#....", "####.", "#....", "#....", "#...."),
    "G": (".###.", "#...#", "#....", "#.###", "#...#", "#...#", ".###."),
    "H": ("#...#", "#...#", "#...#", "#####", "#...#", "#...#", "#...#"),
    "I": (".###.", "..#..", "..#..", "..#..", "..#..", "..#..", ".###."),
    "J": ("..###", "...#.", "...#.", "...#.", "...#.", "#..#.", ".##.."),
    "K": ("#...#", "#..#.", "#.#..", "##...", "#.#..", "#..#.", "#...#"),
    "L": ("#....", "#....", "#....", "#....", "#....", "#....", "#####"),
    "M": ("#...#", "##.##", "#.#.#", "#...#", "#...#", "#...#", "#...#"),
    "N": ("#...#", "##..#", "#.#.#", "#..##", "#...#", "#...#", "#...#"),
    "O": (".###.", "#...#", "#...#", "#...#", "#...#", "#...#", ".###."),
    "P": ("####.", "#...#", "#...#", "####.", "#....", "#....", "#...."),
    "Q": (".###.", "#...#", "#...#", "#...#", "#.#.#", "#..#.", ".##.#"),
    "R": ("####.", "#...#", "#...#", "####.", "#.#..", "#..#.", "#...#"),
    "S": (".####", "#....", "#....", ".###.", "....#", "....#", "####."),
    "T": ("#####", "..#..", "..#..", "..#..", "..#..", "..#..", "..#.."),
    "U": ("#...#", "#...#", "#...#", "#...#", "#...#", "#...#", ".###."),
    "V": ("#...#", "#...#", "#...#", "#...#", "#...#", ".#.#.", "..#.."),
    "W": ("#...#", "#...#", "#...#", "#...#", "#.#.#", "##.##", "#...#"),
    "X": ("#...#", "#...#", ".#.#.", "..#..", ".#.#.", "#...#", "#...#"),
    "Y": ("#...#", "#...#", ".#.#.", "..#..", "..#..", "..#..", "..#.."),
    "Z": ("#####", "....#", "...#.", "..#..", ".#...", "#....", "#####"),
    " ": (".....", ".....", ".....", ".....", ".....", ".....", "....."),
    ".": (".....", ".....", ".....", ".....", ".....", "..#..", "..#.."),
    ",": (".....", ".....", ".....", ".....", "..#..", "..#..", ".#..."),
    ":": (".....", "..#..", "..#..", ".....", "..#..", "..#..", "....."),
    "-": (".....", ".....", ".....", "#####", ".....", ".....", "....."),
    "_": (".....", ".....", ".....", ".....", ".....", ".....", "#####"),
    "/": ("....#", "...#.", "...#.", "..#..", ".#...", ".#...", "#...."),
    "(": ("...#.", "..#..", ".#...", ".#...", ".#...", "..#..", "...#."),
    ")": (".#...", "..#..", "...#.", "...#.", "...#.", "..#..", ".#..."),
    "[": (".###.", ".#...", ".#...", ".#...", ".#...", ".#...", ".###."),
    "]": (".###.", "...#.", "...#.", "...#.", "...#.", "...#.", ".###."),
    "#": (".#.#.", ".#.#.", "#####", ".#.#.", "#####", ".#.#.", ".#.#."),
    "+": (".....", "..#..", "..#..", "#####", "..#..", "..#..", "....."),
    "=": (".....", ".....", "#####", ".....", "#####", ".....", "....."),
    "%": ("#...#", "#..#.", "...#.", "..#..", ".#...", ".#..#", "#...#"),
    "@": (".###.", "#...#", "#.###", "#.#.#", "#.###", "#....", ".###."),
    "*": (".....", "#.#.#", ".###.", "#####", ".###.", "#.#.#", "....."),
    "?": (".###.", "#...#", "....#", "...#.", "..#..", ".....", "..#.."),
    "!": ("..#..", "..#..", "..#..", "..#..", "..#..", ".....", "..#.."),
    ">": ("#....", ".#...", "..#..", "...#.", "..#..", ".#...", "#...."),
    "<": ("....#", "...#.", "..#..", ".#...", "..#..", "...#.", "....#"),
    "|": ("..#..", "..#..", "..#..", "..#..", "..#..", "..#..", "..#.."),
}

_GLYPHS: Dict[str, Tuple[int, ...]] = {
    char: tuple(
        sum(1 << row_index for row_index, line in enumerate(rows) if line[col] == "#")
        for col in range(5)
    )
    for char, rows in _GLYPH_ROWS.items()
}


def _glyph(char: str) -> Tuple[int, ...]:
    if char in _GLYPHS:
        return _GLYPHS[char]
    upper = char.upper()
    if upper in _GLYPHS:
        return _GLYPHS[upper]
    return _GLYPHS["?"]


def _rgb(color: str) -> Tuple[int, int, int]:
    value = (color or "#000000").lstrip("#")
    if len(value) == 3:
        value = "".join(ch * 2 for ch in value)
    return int(value[0:2], 16), int(value[2:4], 16), int(value[4:6], 16)


# --------------------------------------------------------------------------- #
# Canvas PNG
# --------------------------------------------------------------------------- #
class PngCanvas:
    def __init__(self, width: int, height: int, background: str = "#ffffff"):
        self.w = max(1, int(width))
        self.h = max(1, int(height))
        r, g, b = _rgb(background)
        self.buf = bytearray(bytes((r, g, b)) * (self.w * self.h))

    def rect(self, x, y, width, height, color: str) -> None:
        x0, y0 = max(0, int(x)), max(0, int(y))
        x1, y1 = min(self.w, int(x + width)), min(self.h, int(y + height))
        if x1 <= x0 or y1 <= y0:
            return
        r, g, b = _rgb(color)
        span = bytes((r, g, b)) * (x1 - x0)
        for yy in range(y0, y1):
            start = (yy * self.w + x0) * 3
            self.buf[start:start + len(span)] = span

    def text(self, x, y, text: str, color: str, scale: int = 1) -> None:
        r, g, b = _rgb(color)
        cursor = int(x)
        for char in text:
            glyph = _glyph(char)
            for col_index, column_bits in enumerate(glyph):
                for row in range(7):
                    if not column_bits >> row & 1:
                        continue
                    sx = cursor + col_index * scale
                    sy = int(y) + row * scale
                    x0, x1 = max(0, sx), min(self.w, sx + scale)
                    y0, y1 = max(0, sy), min(self.h, sy + scale)
                    if x1 <= x0 or y1 <= y0:
                        continue
                    span = bytes((r, g, b)) * (x1 - x0)
                    for yy in range(y0, y1):
                        start = (yy * self.w + x0) * 3
                        self.buf[start:start + len(span)] = span
            cursor += 6 * scale

    def to_png(self, text_meta: Optional[Dict[str, str]] = None) -> bytes:
        raw = bytearray()
        stride = self.w * 3
        for y in range(self.h):
            raw.append(0)
            raw += self.buf[y * stride:(y + 1) * stride]
        output = b"\x89PNG\r\n\x1a\n"
        output += _chunk(b"IHDR", struct.pack(">IIBBBBB", self.w, self.h, 8, 2, 0, 0, 0))
        for key, value in (text_meta or {}).items():
            payload = (key.encode("latin-1", "replace") + b"\x00"
                       + str(value).encode("latin-1", "replace"))
            output += _chunk(b"tEXt", payload)
        output += _chunk(b"IDAT", zlib.compress(bytes(raw), 6))
        output += _chunk(b"IEND", b"")
        return output


def _chunk(tag: bytes, data: bytes) -> bytes:
    return (struct.pack(">I", len(data)) + tag + data
            + struct.pack(">I", zlib.crc32(tag + data) & 0xFFFFFFFF))


# --------------------------------------------------------------------------- #
# Layout (compartilhado por SVG e PNG)
# --------------------------------------------------------------------------- #
Op = Tuple

def _draw_ops(width: int, height: int, ops: Sequence[Op]) -> List[Op]:
    return [("rect", 0, 0, width, height, "#ffffff")] + list(ops)


def layout_table(title: str, subtitle_lines: Sequence[str], columns, rows,
                 options: Optional[Dict[str, Any]] = None) -> Tuple[int, int, List[Op]]:
    options = dict(options or {})
    scale = int(options.get("scale", 2))
    cw, lh, pad = 6 * scale, 11 * scale, 2 * scale
    max_col = int(options.get("max_col_chars", 34))
    min_col = int(options.get("min_col_chars", 6))
    budget = int(options.get("max_total_chars", 150))
    max_rows = int(options.get("max_rows", 200))

    shown = list(rows)[:max_rows]
    grid = [[cell_text(row.get(col.name)) for col in columns] for row in shown]
    widths = []
    for index, col in enumerate(columns):
        width = len(col.label)
        for line in grid:
            width = max(width, len(line[index]))
        widths.append(min(max_col, max(min_col, width)))

    def total(ws):
        return sum(ws) + 2 * len(ws) + 2

    while total(widths) > budget:
        widest = max(range(len(widths)), key=lambda k: widths[k])
        if widths[widest] <= min_col:
            break
        widths[widest] -= 1

    chars = total(widths)
    width = pad * 2 + chars * cw
    ops: List[Op] = []
    y = pad

    if title:
        ops.append(("text", pad, y, truncate(title, chars), "#10233d", scale, True))
        y += lh + pad
    for line in subtitle_lines:
        for part in _wrap(line, chars):
            ops.append(("text", pad, y, part, "#5b6b7c", scale, False))
            y += lh - 2 * scale
    y += pad

    inner_width = (sum(widths) + 2 * len(widths)) * cw
    ops.append(("rect", pad, y, inner_width, lh, "#1f3a5f"))
    x = pad + cw
    for col, width_chars in zip(columns, widths):
        ops.append(("text", x, y + 2 * scale, truncate(col.label, width_chars), "#ffffff", scale, True))
        x += (width_chars + 2) * cw
    y += lh

    for row_index, line in enumerate(grid):
        if row_index % 2 == 1:
            ops.append(("rect", pad, y, inner_width, lh, "#f4f6f8"))
        x = pad + cw
        for value, width_chars in zip(line, widths):
            text = truncate(value, width_chars)
            color = "#8a6d3b" if ("***" in text) else "#0b1b2b"
            ops.append(("text", x, y + 2 * scale, text, color, scale, False))
            x += (width_chars + 2) * cw
        y += lh

    if len(rows) > max_rows:
        ops.append(("text", pad, y + 2 * scale,
                    f"... {len(rows) - max_rows} linha(s) omitida(s) nesta imagem",
                    "#5b6b7c", scale, False))
        y += lh

    y += pad
    return width, y, _draw_ops(width, y, ops)


def _wrap(text: str, width: int) -> List[str]:
    lines = []
    for paragraph in str(text).split("\n"):
        rest = paragraph
        while len(rest) > width:
            lines.append(rest[:width])
            rest = rest[width:]
        lines.append(rest)
    return lines


def layout_bar_chart(title: str, subtitle_lines: Sequence[str], labels: Sequence[str],
                     values: Sequence[float], options: Optional[Dict[str, Any]] = None
                     ) -> Tuple[int, int, List[Op]]:
    options = dict(options or {})
    scale = int(options.get("scale", 2))
    cw, lh, pad = 6 * scale, 12 * scale, 2 * scale
    max_label = int(options.get("max_label_chars", 28))
    budget = int(options.get("max_total_chars", 150))
    color = options.get("color", "#2f6db5")

    labels = list(labels) or ["(sem dados)"]
    values = list(values) or [0]

    def num(value: float) -> str:
        return str(int(value)) if float(value) == int(value) else f"{value:.2f}"

    label_w = min(max_label, max([len(str(label)) for label in labels] + [4]))
    value_w = max([len(num(value)) for value in values] + [4])
    bar_w = max(10, budget - label_w - value_w - 4)
    peak = max([value for value in values] + [0]) or 1
    width = pad * 2 + (label_w + 2 + bar_w + 2 + value_w) * cw

    ops: List[Op] = []
    y = pad
    if title:
        ops.append(("text", pad, y, truncate(title, budget), "#10233d", scale, True))
        y += lh + pad
    for line in subtitle_lines:
        for part in _wrap(line, budget):
            ops.append(("text", pad, y, part, "#5b6b7c", scale, False))
            y += lh - 2 * scale
    y += pad

    bar_x = pad + (label_w + 2) * cw
    for label, value in zip(labels, values):
        ops.append(("text", pad, y + 2 * scale, truncate(str(label), label_w), "#0b1b2b", scale, False))
        ops.append(("rect", bar_x, y + 2 * scale, bar_w * cw, lh - 4 * scale, "#e3e9ef"))
        filled = int(round(bar_w * (float(value) / float(peak)))) if peak else 0
        ops.append(("rect", bar_x, y + 2 * scale, max(1, filled) * cw, lh - 4 * scale, color))
        ops.append(("text", bar_x + (bar_w + 2) * cw, y + 2 * scale, num(value), "#0b1b2b", scale, False))
        y += lh
    y += pad
    return width, y, _draw_ops(width, y, ops)


# --------------------------------------------------------------------------- #
# Renderizadores finais
# --------------------------------------------------------------------------- #
def ops_to_svg(width: int, height: int, ops: Sequence[Op], metadata: Optional[str] = None) -> bytes:
    out = [f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" '
           f'viewBox="0 0 {width} {height}" role="img">',
           "<title>ORI SIEM export</title>"]
    if metadata:
        out.append("<metadata>" + escape(metadata) + "</metadata>")
    for op in ops:
        if op[0] == "rect":
            _, x, y, w, h, fill = op
            out.append(f'<rect x="{x}" y="{y}" width="{w}" height="{h}" fill="{fill}"/>')
        else:
            _, x, y, text, color, scale, bold = op
            size = 7 * scale
            weight = ' font-weight="bold"' if bold else ""
            out.append(
                f'<text x="{x}" y="{y + size}" font-family="DejaVu Sans Mono,Menlo,Consolas,monospace" '
                f'font-size="{size}"{weight} fill="{color}" xml:space="preserve">{escape(text)}</text>'
            )
    out.append("</svg>")
    return "".join(out).encode("utf-8")


def ops_to_png(width: int, height: int, ops: Sequence[Op], metadata: Optional[str] = None) -> bytes:
    canvas = PngCanvas(width, height, "#ffffff")
    for op in ops:
        if op[0] == "rect":
            _, x, y, w, h, fill = op
            canvas.rect(x, y, w, h, fill)
        else:
            _, x, y, text, color, scale, _bold = op
            canvas.text(x, y, text, color, scale)
    meta = {"Software": "ORI SIEM ori_export", "Title": "ORI SIEM export"}
    if metadata:
        meta["Comment"] = metadata
    return canvas.to_png(meta)


def _subtitle(meta: Dict[str, Any]) -> List[str]:
    text = meta.get("provenance_text") or ""
    return [line for line in text.split("\n") if line.strip()]


def table_svg(title, subtitle_lines, columns, rows, options=None, metadata=None) -> bytes:
    width, height, ops = layout_table(title, subtitle_lines, columns, rows, options)
    return ops_to_svg(width, height, ops, metadata)


def table_png(title, subtitle_lines, columns, rows, options=None, metadata=None) -> bytes:
    width, height, ops = layout_table(title, subtitle_lines, columns, rows, options)
    return ops_to_png(width, height, ops, metadata)


def chart_svg(title, subtitle_lines, labels, values, options=None, metadata=None) -> bytes:
    width, height, ops = layout_bar_chart(title, subtitle_lines, labels, values, options)
    return ops_to_svg(width, height, ops, metadata)


def chart_png(title, subtitle_lines, labels, values, options=None, metadata=None) -> bytes:
    width, height, ops = layout_bar_chart(title, subtitle_lines, labels, values, options)
    return ops_to_png(width, height, ops, metadata)