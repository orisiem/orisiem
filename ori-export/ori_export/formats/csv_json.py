"""Renderizadores CSV, JSON e JSONL."""
from __future__ import annotations

import csv
import io
import json
from typing import Any, Dict, List, Sequence

from .common import cell_text


def render_csv(columns, rows, meta: Dict[str, Any]) -> bytes:
    options = meta.get("options") or {}
    header_mode = options.get("csv_header", "label")
    buffer = io.StringIO(newline="")
    prov_text = meta.get("provenance_text") or ""
    if prov_text and options.get("provenance_mode", "comment") == "comment":
        for line in prov_text.split("\n"):
            buffer.write("# " + line + "\n")
    writer = csv.writer(buffer, lineterminator="\n")
    writer.writerow([c.label if header_mode == "label" else c.name for c in columns])
    for row in rows:
        writer.writerow([cell_text(row.get(c.name)) for c in columns])
    return buffer.getvalue().encode("utf-8")


def read_csv(raw) -> List[Dict[str, str]]:
    """Lê de volta um CSV gerado pelo ori_export (ignora comentários '#')."""
    text = raw.decode("utf-8") if isinstance(raw, (bytes, bytearray)) else raw
    lines = [line for line in text.splitlines() if line and not line.startswith("#")]
    parsed = list(csv.reader(lines))
    if not parsed:
        return []
    header, body = parsed[0], parsed[1:]
    return [dict(zip(header, values)) for values in body]


def render_json(columns, rows, meta: Dict[str, Any]) -> bytes:
    payload = {
        "provenance": meta.get("provenance") or {},
        "dataset": {
            "name": meta.get("dataset_name") or "",
            "context": meta.get("context") or "",
            "row_count": len(rows),
            "columns": [
                {"name": c.name, "label": c.label, "kind": c.kind, "sensitive": c.sensitive}
                for c in columns
            ],
        },
        "rows": [{c.name: row.get(c.name) for c in columns} for row in rows],
    }
    return json.dumps(payload, ensure_ascii=False, indent=2, default=str).encode("utf-8")


def render_jsonl(columns, rows, meta: Dict[str, Any]) -> bytes:
    lines: List[str] = []
    provenance = meta.get("provenance") or {}
    if provenance:
        lines.append(json.dumps({"_provenance": provenance}, ensure_ascii=False, default=str))
    for row in rows:
        lines.append(json.dumps({c.name: row.get(c.name) for c in columns},
                                ensure_ascii=False, default=str))
    return ("\n".join(lines) + "\n").encode("utf-8")


def read_jsonl(raw) -> Sequence[Dict[str, Any]]:
    text = raw.decode("utf-8") if isinstance(raw, (bytes, bytearray)) else raw
    return [json.loads(line) for line in text.splitlines() if line.strip()]