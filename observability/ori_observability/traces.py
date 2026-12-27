"""Armazenamento de traces do pipeline (buffer circular com retenção por tempo)."""
from __future__ import annotations

import collections
import threading
import time
from typing import Any, Deque, Dict, List, Optional

from .models import Span


def _ordered_spans(spans: List[Span]) -> List[Span]:
    """Ordena spans por etapa; o span raiz (sem parent_span_id) fica por último.

    O span raiz `pipeline.event` guarda o instante de início do evento, que é
    anterior ao de todas as etapas — ordenar apenas por `started_at` o colocava
    primeiro. A ordem de exibição precisa ser: etapas em ordem cronológica e,
    ao final, o span raiz que consolida a duração total.
    """
    return sorted(spans, key=lambda s: (1 if s.parent_span_id is None else 0, s.started_at))


class TraceStore:
    def __init__(self, max_items: int = 2000, retention_seconds: int = 900,
                 clock=time.time) -> None:
        self._lock = threading.RLock()
        self._max_items = max(1, int(max_items))
        self._retention = max(1, int(retention_seconds))
        self._clock = clock
        self._traces: "collections.OrderedDict[str, Dict[str, Any]]" = collections.OrderedDict()

    def record(self, span: Span) -> None:
        with self._lock:
            entry = self._traces.get(span.trace_id)
            if entry is None:
                entry = {"trace_id": span.trace_id, "started_at": span.started_at,
                         "last_at": span.started_at, "source": span.source,
                         "event_id": span.event_id, "spans": []}
                self._traces[span.trace_id] = entry
            entry["spans"].append(span)
            entry["started_at"] = min(entry["started_at"], span.started_at)
            entry["last_at"] = max(entry["last_at"], span.started_at + span.duration_ms / 1000.0)
            self._traces.move_to_end(span.trace_id)
            while len(self._traces) > self._max_items:
                self._traces.popitem(last=False)

    def purge(self, now: Optional[float] = None) -> int:
        now = self._clock() if now is None else now
        removed = 0
        with self._lock:
            for trace_id in list(self._traces.keys()):
                entry = self._traces[trace_id]
                if now - entry["started_at"] > self._retention:
                    del self._traces[trace_id]
                    removed += 1
                else:
                    break  # OrderedDict: mais antigo primeiro
        return removed

    def summary(self, trace_id: str) -> Optional[Dict[str, Any]]:
        with self._lock:
            entry = self._traces.get(trace_id)
            if entry is None:
                return None
            spans = _ordered_spans(entry["spans"])
            stages = [{"stage": s.stage, "duration_ms": round(s.duration_ms, 3),
                       "status": s.status, "started_at": s.started_at} for s in spans]
            return {
                "trace_id": trace_id, "source": entry["source"], "event_id": entry["event_id"],
                "started_at": entry["started_at"],
                "total_duration_ms": round((entry["last_at"] - entry["started_at"]) * 1000.0, 3),
                "status": "error" if any(s.status != "ok" for s in spans) else "ok",
                "span_count": len(spans), "stages": stages,
                "spans": [s.to_dict() for s in spans],
            }

    def recent(self, limit: int = 25) -> List[Dict[str, Any]]:
        with self._lock:
            ids = list(self._traces.keys())[-max(1, int(limit)):][::-1]
        result = []
        for trace_id in ids:
            item = self.summary(trace_id)
            if item:
                item.pop("spans", None)
                result.append(item)
        return result

    def get(self, trace_id: str) -> Optional[Dict[str, Any]]:
        return self.summary(trace_id)

    def spans(self, limit: int = 200) -> List[Span]:
        with self._lock:
            collected: List[Span] = []
            for entry in list(self._traces.values()):
                collected.extend(entry["spans"])
        collected.sort(key=lambda s: s.started_at)
        return collected[-max(1, int(limit)):]

    def count(self) -> int:
        with self._lock:
            return len(self._traces)