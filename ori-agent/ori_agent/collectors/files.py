"""Coletor de arquivos de log (real): tail com offset persistido, rotação e truncamento."""

from __future__ import annotations

import glob as globlib
import os
from typing import Any, Iterator

from .base import Collector, CollectorContext, FileTailer, raw_field

MAX_PATHS = 200


class FilesCollector(Collector):
    name = "files"
    capabilities = ("log_file",)

    def __init__(self, ctx: CollectorContext) -> None:
        super().__init__(ctx)
        self._patterns: list[str] = []
        self._tailers: dict[str, FileTailer] = {}
        self._read_from_end = True
        self._max_line_bytes = 8192
        self._rotate_detect = "inode+size"
        self._multiline: str | None = None
        self._severity = 2

    def on_configure(self) -> None:
        self._patterns = [str(p) for p in (self.cfg_get("paths") or [])]
        self._read_from_end = bool(self.cfg_get("read_from_end", True))
        self._max_line_bytes = int(self.cfg_get("max_line_bytes", 8192))
        self._rotate_detect = str(self.cfg_get("rotate_detect", "inode+size"))
        self._multiline = self.cfg_get("multiline_start") or None
        self._severity = int(self.cfg_get("severity", 2))
        self._tailers = {}

    # ---------------------------------------------------------------- interno
    def _resolve_paths(self) -> list[str]:
        out: list[str] = []
        for pattern in self._patterns:
            if any(ch in pattern for ch in "*?["):
                matches = sorted(globlib.glob(pattern))
            else:
                matches = [pattern]
            for match in matches:
                if os.path.isfile(match) and match not in out:
                    out.append(match)
                if len(out) >= MAX_PATHS:
                    return out
        return out

    def _tailer_for(self, path: str) -> FileTailer:
        tailer = self._tailers.get(path)
        if tailer is None:
            tailer = FileTailer(
                path,
                self.ctx.state,
                max_line_bytes=self._max_line_bytes,
                read_from_end=self._read_from_end,
                rotate_detect=self._rotate_detect,
                multiline_start=self._multiline,
            )
            self._tailers[path] = tailer
        return tailer

    def _meta_event(self, path: str, action: str, severity: int, extra: dict[str, Any]) -> dict[str, Any]:
        return {
            "category": "log",
            "module": "files",
            "action": action,
            "source": "local_file",
            "severity": severity,
            "file": {"path": path},
            "labels": {"collector": "files", "path": path, **extra},
        }

    # ----------------------------------------------------------------- coleta
    def collect(self) -> Iterator[dict[str, Any]]:
        for path in self._resolve_paths():
            tailer = self._tailer_for(path)
            result = tailer.read()

            if result.rotated:
                self.bump("rotations")
                yield self._meta_event(path, "file_rotated", 2, {"reason": "inode_changed"})
            if result.truncated:
                self.bump("truncations")
                yield self._meta_event(path, "file_truncated", 3, {"reason": "size_shrunk"})

            for line in result.lines:
                self.bump("lines")
                yield {
                    "category": "log",
                    "module": "files",
                    "action": "log_line",
                    "source": "local_file",
                    "severity": self._severity,
                    "file": {"path": path},
                    "raw": raw_field(line),
                    "labels": {"collector": "files", "path": path},
                }

    def on_stop(self) -> None:
        for tailer in self._tailers.values():
            tailer.flush()

    def health(self) -> dict[str, Any]:
        base = super().health()
        base["detail"] = base["detail"] if base["detail"] != "ok" else f"{len(self._tailers)} arquivos monitorados"
        base["counters"]["files"] = len(self._tailers)
        base["counters"]["lines_read"] = sum(t.lines_read for t in self._tailers.values())
        return base