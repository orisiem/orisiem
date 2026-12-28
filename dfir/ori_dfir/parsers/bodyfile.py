# ori_dfir/parsers/bodyfile.py
from __future__ import annotations

from ..models import NormalizedEvent
from ..timeutil import parse_timestamp
from .base import BaseParser, ParseContext, ParseResult


class BodyfileParser(BaseParser):
    """Linhas de tempo de metadados (formato bodyfile de 11 campos separados por '|').

    epoch|nome|inode|mode|uid|gid|size|atime|mtime|ctime|crtime
    Gera um evento normalizado por timestamp presente (atime, mtime, ctime, crtime).
    """
    kind = "bodyfile"

    def parse(self, path: str, ctx: ParseContext) -> ParseResult:
        res = ParseResult()
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            for lineno, line in enumerate(fh, 1):
                line = line.rstrip("\n")
                if not line.strip():
                    continue
                res.lines_processed += 1
                fields = line.split("|")
                if len(fields) < 11:
                    res.fail(lineno, "linha de timeline com menos de 11 campos")
                    continue
                name, mode, size = fields[1], fields[3], fields[6]
                stamps = {
                    "atime": fields[7], "mtime": fields[8], "ctime": fields[9], "crtime": fields[10],
                }
                produced = 0
                for label, value in stamps.items():
                    if not value or value.strip() in ("0", ""):
                        continue
                    try:
                        ts_utc, off = parse_timestamp(value.strip(), 0)
                    except ValueError:
                        res.fail(lineno, f"epoch invalido em {label}: {value}")
                        continue
                    res.add(NormalizedEvent(
                        timestamp_utc=ts_utc,
                        timestamp_raw=str(value.strip()),
                        tz_offset_minutes=off,
                        source_type=ctx.source_type,
                        entity=name,
                        action=f"fs.{label}",
                        description=f"{name} (tamanho={size}, modo={mode})",
                        evidence_id=ctx.evidence_id,
                        artifact_id=ctx.artifact_id,
                        raw_ref=f"line {lineno}",
                    ))
                    produced += 1
                if produced == 0:
                    res.fail(lineno, "nenhum timestamp valido na linha")
        return res