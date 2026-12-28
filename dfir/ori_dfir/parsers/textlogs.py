# ori_dfir/parsers/textlogs.py
from __future__ import annotations

import re

from ..models import NormalizedEvent
from ..timeutil import parse_timestamp
from .base import BaseParser, ParseContext, ParseResult

_ISO_LINE = re.compile(
    r"^(?P<ts>\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)\s+(?P<rest>.*)$"
)
_SYSLOG_LINE = re.compile(
    r"^(?P<mon>[A-Z][a-z]{2})\s+(?P<day>\d{1,2})\s+(?P<time>\d{2}:\d{2}:\d{2})\s+"
    r"(?P<host>\S+)\s+(?P<proc>[^:]+?):\s?(?P<msg>.*)$"
)
# Ordem importa: padroes mais especificos primeiro.
# "for invalid user admin" deve resolver para "admin", nunca para "invalid".
_USER_PATTERNS = (
    re.compile(r"for invalid user ([A-Za-z0-9_.\-]{1,64})"),
    re.compile(r"for user ([A-Za-z0-9_.\-]{1,64})"),
    re.compile(r"\buser=([A-Za-z0-9_.\-]{1,64})"),
    re.compile(r"\bfor ([A-Za-z0-9_.\-]{1,64})"),
)
KEYWORDS = (
    ("accepted password", "auth.success"),
    ("accepted publickey", "auth.success"),
    ("failed password", "auth.failure"),
    ("invalid user", "auth.failure"),
    ("session opened", "session.open"),
    ("session closed", "session.close"),
    ("sudo:", "priv.sudo"),
    ("connection closed", "conn.close"),
    ("connection reset", "conn.reset"),
    ("disconnect", "conn.close"),
    ("error", "error"),
)


def classify(message: str) -> str:
    low = message.lower()
    for kw, action in KEYWORDS:
        if kw in low:
            return action
    return "log"


def extract_user(text: str) -> str:
    for pat in _USER_PATTERNS:
        m = pat.search(text)
        if m:
            return m.group(1)
    return ""


class TextLogParser(BaseParser):
    """Logs texto com timestamp ISO ou syslog (RFC3164 sem ano)."""
    kind = "textlog"

    def parse(self, path: str, ctx: ParseContext) -> ParseResult:
        res = ParseResult()
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            for lineno, line in enumerate(fh, 1):
                line = line.rstrip("\n")
                if not line.strip():
                    continue
                res.lines_processed += 1
                try:
                    ev = self._line_to_event(line, lineno, ctx)
                except ValueError as exc:
                    res.fail(lineno, str(exc))
                    continue
                res.add(ev)
        return res

    def _line_to_event(self, line: str, lineno: int, ctx: ParseContext) -> NormalizedEvent:
        m = _ISO_LINE.match(line)
        if m:
            ts_raw = m.group("ts")
            ts_utc, off = parse_timestamp(ts_raw, ctx.tz_offset_minutes, ctx.default_year)
            rest = m.group("rest")
        else:
            m = _SYSLOG_LINE.match(line)
            if not m:
                raise ValueError("linha sem timestamp reconhecivel")
            ts_raw = f"{m.group('mon')} {m.group('day')} {m.group('time')}"
            ts_utc, off = parse_timestamp(ts_raw, ctx.tz_offset_minutes, ctx.default_year)
            rest = f"{m.group('host')} {m.group('proc').strip()}: {m.group('msg')}"
        user = extract_user(rest)
        return NormalizedEvent(
            timestamp_utc=ts_utc,
            timestamp_raw=ts_raw,
            tz_offset_minutes=off,
            source_type=ctx.source_type,
            entity=user or ctx.entity or "",
            action=classify(rest),
            description=rest[:1000],
            evidence_id=ctx.evidence_id,
            artifact_id=ctx.artifact_id,
            raw_ref=f"line {lineno}",
        )