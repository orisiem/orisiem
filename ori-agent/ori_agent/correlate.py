"""Motor de correlação local declarativo (XDR leve).

Regras vêm da política assinada. Sinal é o ponto final: nunca executa ação.
"""

from __future__ import annotations

import re
import threading
import time
from collections import defaultdict, deque
from typing import Any

from .policy import ALLOWED_CORRELATION_OPS

REGEX_CACHE_MAX = 256


class CorrelationError(Exception):
    """Regra inválida em tempo de execução."""


def get_field(event: dict[str, Any], path: str) -> Any:
    """Acessa campo por caminho pontuado, ex.: process.parent_name."""
    cur: Any = event
    for part in str(path).split("."):
        if isinstance(cur, dict) and part in cur:
            cur = cur[part]
        else:
            return None
    return cur


class CorrelationEngine:
    """Janela em memória com teto; regras declarativas; supressão por grupo."""

    def __init__(self, max_window: int = 50000) -> None:
        self.max_window = int(max_window)
        self._lock = threading.RLock()
        self._rules: list[dict[str, Any]] = []
        self._window: deque[tuple[float, dict[str, Any]]] = deque()
        self._hits: dict[tuple[str, tuple], deque[tuple[float, str]]] = defaultdict(deque)
        self._suppressed: dict[tuple[str, tuple], float] = {}
        self._regex: dict[str, re.Pattern[str]] = {}
        self.window_drops = 0
        self.signals_total = 0

    # ------------------------------------------------------------- configuração
    def configure(self, rules: list[dict[str, Any]], enabled: bool = True) -> None:
        with self._lock:
            self._rules = [r for r in (rules or []) if isinstance(r, dict)] if enabled else []
            self._window.clear()
            self._hits.clear()
            self._suppressed.clear()

    @property
    def rule_count(self) -> int:
        return len(self._rules)

    @property
    def active_rule_count(self) -> int:
        return sum(1 for r in self._rules if r.get("enabled"))

    # ---------------------------------------------------------------- avaliação
    def _regex_for(self, pattern: str) -> re.Pattern[str]:
        compiled = self._regex.get(pattern)
        if compiled is None:
            if len(self._regex) >= REGEX_CACHE_MAX:
                self._regex.clear()
            compiled = re.compile(pattern)
            self._regex[pattern] = compiled
        return compiled

    def _leaf(self, cond: dict[str, Any], event: dict[str, Any]) -> bool:
        op = cond.get("op")
        if op not in ALLOWED_CORRELATION_OPS:
            return False
        value = get_field(event, cond.get("field", ""))
        expected = cond.get("value")
        try:
            if op == "eq":
                return value == expected
            if op == "ne":
                return value != expected
            if op == "in":
                return value in (expected or [])
            if op == "exists":
                return (value is not None) == bool(expected if expected is not None else True)
            if op == "contains":
                return isinstance(value, str) and str(expected) in value
            if op == "startswith":
                return isinstance(value, str) and value.startswith(str(expected))
            if op == "regex":
                return isinstance(value, str) and bool(self._regex_for(str(expected)).search(value))
            if value is None:
                return False
            if op == "gt":
                return value > expected
            if op == "lt":
                return value < expected
            if op == "gte":
                return value >= expected
            if op == "lte":
                return value <= expected
        except (TypeError, re.error):
            return False
        return False

    def _match_block(self, block: Any, event: dict[str, Any]) -> bool:
        if block is None:
            return True
        if not isinstance(block, dict):
            return False
        if "all" in block:
            return all(self._match_block(child, event) for child in block["all"])
        if "any" in block:
            return any(self._match_block(child, event) for child in block["any"])
        return self._leaf(block, event)

    def _match_sequence(self, sequence: list[dict[str, Any]], event: dict[str, Any], now: float) -> bool:
        """O evento atual satisfaz o último passo; os anteriores vêm da janela."""
        if not self._match_block(sequence[-1], event):
            return False
        for step in sequence[:-1]:
            within = float(step.get("within_seconds", 60))
            same_as = step.get("same_as") or []
            found = False
            for ts, candidate in reversed(self._window):
                if now - ts > within:
                    break
                if not self._match_block(step, candidate):
                    continue
                if all(get_field(candidate, f) == get_field(event, f) for f in same_as):
                    found = True
                    break
            if not found:
                return False
        return True

    @staticmethod
    def _group_key(rule: dict[str, Any], event: dict[str, Any]) -> tuple:
        fields = (rule.get("threshold") or {}).get("group_by") or ["host_id"]
        return tuple(str(get_field(event, f)) for f in fields)

    def _signal(
        self, rule: dict[str, Any], event: dict[str, Any], group_key: tuple,
        matched_ids: list[str], now: float,
    ) -> dict[str, Any]:
        emit = rule.get("emit") or {}
        return {
            "rule_id": str(rule["id"]),
            "rule_version": int(rule.get("version", 1)),
            "name": str(rule.get("name", rule["id"])),
            "severity": int(rule.get("severity", 5)),
            "category": "xdr",
            "module": "correlate",
            "action": str(emit.get("action", "signal_raised")),
            "mitre": emit.get("mitre") or {},
            "group_key": list(group_key),
            "matched_event_ids": matched_ids,
            "trigger_event_id": event.get("event_id"),
            "ts": round(now, 3),
        }

    # ------------------------------------------------------------------ público
    def process(self, event: dict[str, Any], now: float | None = None) -> list[dict[str, Any]]:
        now = time.time() if now is None else float(now)
        with self._lock:
            self._window.append((now, event))
            while len(self._window) > self.max_window:
                self._window.popleft()
                self.window_drops += 1

            signals: list[dict[str, Any]] = []
            for rule in self._rules:
                if not rule.get("enabled"):
                    continue
                try:
                    signal = self._evaluate(rule, event, now)
                except Exception:
                    continue
                if signal is not None:
                    signals.append(signal)
                    self.signals_total += 1
            return signals

    def _evaluate(self, rule: dict[str, Any], event: dict[str, Any], now: float) -> dict[str, Any] | None:
        if not self._match_block(rule.get("match"), event):
            return None
        sequence = rule.get("sequence") or []
        if sequence and not self._match_sequence(sequence, event, now):
            return None

        key = (str(rule["id"]), self._group_key(rule, event))
        if self._suppressed.get(key, 0) > now:
            return None

        window = float(rule.get("window_seconds", 60))
        hits = self._hits[key]
        hits.append((now, str(event.get("event_id") or "")))
        while hits and now - hits[0][0] > window:
            hits.popleft()

        threshold = int((rule.get("threshold") or {}).get("count", 1))
        if len(hits) < threshold:
            return None

        matched_ids = [event_id for _, event_id in hits if event_id]
        self._suppressed[key] = now + float(rule.get("suppress_seconds", 0))
        hits.clear()
        return self._signal(rule, event, key[1], matched_ids, now)

    def reset(self) -> None:
        with self._lock:
            self._window.clear()
            self._hits.clear()
            self._suppressed.clear()