# ori_dfir/parsers/base.py
from __future__ import annotations

from dataclasses import dataclass, field

from ..models import NormalizedEvent


@dataclass
class ParseContext:
    evidence_id: str
    artifact_id: str
    source_type: str
    tz_offset_minutes: int = 0
    default_year: int | None = None
    entity: str = ""
    options: dict = field(default_factory=dict)


@dataclass
class ParseResult:
    events: list = field(default_factory=list)
    errors: list = field(default_factory=list)
    lines_processed: int = 0

    def add(self, ev: NormalizedEvent):
        self.events.append(ev)

    def fail(self, line: int, message: str):
        self.errors.append({"line": line, "error": message})


class BaseParser:
    kind = "base"

    def parse(self, path: str, ctx: ParseContext) -> ParseResult:
        raise NotImplementedError