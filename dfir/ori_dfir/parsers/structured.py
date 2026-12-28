# ori_dfir/parsers/structured.py
from __future__ import annotations

import csv
import json
import os

from ..models import NormalizedEvent
from ..timeutil import parse_timestamp
from .base import BaseParser, ParseContext, ParseResult

DEFAULT_MAP = {
    "timestamp": "timestamp",
    "entity": "entity",
    "action": "action",
    "description": "description",
}


class StructuredArtifactParser(BaseParser):
    """Artefatos exportados em CSV/TSV/JSON (historico, registros, metadados).

    options["field_map"] permite mapear colunas:
    {"timestamp": "ts_origem", "entity": "usuario", "action": "evento", "description": "detalhe"}
    """
    kind = "structured"

    def parse(self, path: str, ctx: ParseContext) -> ParseResult:
        res = ParseResult()
        ext = os.path.splitext(path)[1].lower()
        try:
            if ext == ".json":
                rows = self._load_json(path)
            elif ext in (".csv", ".tsv"):
                rows = self._load_csv(path, "\t" if ext == ".tsv" else ",")
            else:
                raise ValueError(f"extensao nao suportada pelo parser estruturado: {ext}")
        except Exception as exc:  # arquivo inteiro invalido
            res.fail(0, f"falha ao carregar artefato: {exc}")
            return res

        fmap = dict(DEFAULT_MAP)
        fmap.update(ctx.options.get("field_map") or {})
        for idx, row in enumerate(rows, start=1):
            res.lines_processed += 1
            if not isinstance(row, dict):
                res.fail(idx, "registro nao e objeto")
                continue
            raw_ts = row.get(fmap["timestamp"])
            if raw_ts in (None, ""):
                res.fail(idx, "timestamp ausente no registro")
                continue
            try:
                ts_utc, off = parse_timestamp(raw_ts, ctx.tz_offset_minutes, ctx.default_year)
            except ValueError as exc:
                res.fail(idx, f"timestamp invalido: {exc}")
                continue
            desc = row.get(fmap["description"])
            if desc in (None, ""):
                desc = json.dumps(row, ensure_ascii=False, sort_keys=True)
            res.add(NormalizedEvent(
                timestamp_utc=ts_utc,
                timestamp_raw=str(raw_ts),
                tz_offset_minutes=off,
                source_type=ctx.source_type,
                entity=str(row.get(fmap["entity"], "") or ctx.entity or ""),
                action=str(row.get(fmap["action"], "record") or "record"),
                description=str(desc)[:1000],
                evidence_id=ctx.evidence_id,
                artifact_id=ctx.artifact_id,
                raw_ref=f"record {idx}",
            ))
        return res

    def _load_json(self, path: str):
        with open(path, "r", encoding="utf-8-sig", errors="replace") as fh:
            data = json.load(fh)
        if isinstance(data, list):
            return data
        if isinstance(data, dict):
            for key in ("events", "rows", "records", "items", "data"):
                if isinstance(data.get(key), list):
                    return data[key]
            return [data]
        raise ValueError("JSON nao contem lista de registros")

    def _load_csv(self, path: str, delimiter: str):
        with open(path, "r", encoding="utf-8-sig", errors="replace", newline="") as fh:
            reader = csv.DictReader(fh, delimiter=delimiter)
            if not reader.fieldnames:
                raise ValueError("CSV sem cabecalho")
            return [dict(row) for row in reader]