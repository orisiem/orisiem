"""Correlacao temporal sobre acertos de regras de deteccao.

Tipos suportados:
- ``event_count``: N acertos das regras listadas na janela.
- ``value_count``: N valores distintos de ``correlation.field``.
- ``temporal_ordered``: acertos na ordem declarada em ``correlation.rules``
  (este tipo NAO usa ``threshold``).
"""
from __future__ import annotations

import bisect
import re
from collections import defaultdict
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any

from ..errors import RuleError
from ..models import Alert, Event
from .rule import Rule

_SPAN = re.compile(r"^(\d+)\s*([smhd])$")


def parse_span(value: Any) -> timedelta:
    """Converte duracao (numero = segundos, ou 30s/5m/1h/1d) em timedelta."""
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return timedelta(seconds=float(value))
    match = _SPAN.match(str(value).strip().lower())
    if not match:
        raise RuleError(f"timespan invalido: {value!r} (use 30s, 5m, 1h, 1d)")
    amount, unit = int(match.group(1)), match.group(2)
    return timedelta(seconds=amount * {"s": 1, "m": 60, "h": 3600, "d": 86400}[unit])


@dataclass(slots=True)
class _Hit:
    """Acerto de regra dentro de uma janela de correlacao."""

    rule_id: str
    event: Event


class Correlator:
    """Janela deslizante por (regra, chave de grupo), com cooldown."""

    def __init__(self, rules: list[Rule]):
        self.rules = [r for r in rules if r.is_correlation and r.enabled]
        self._windows: dict[tuple, list[_Hit]] = defaultdict(list)
        self._cooldown: dict[tuple, datetime] = {}
        for rule in self.rules:
            self._validate(rule)

    @staticmethod
    def _validate(rule: Rule) -> None:
        """Valida tipo, regras, timespan e campo da correlacao."""
        corr = rule.correlation or {}
        kind = corr.get("type")
        if kind not in ("event_count", "value_count", "temporal_ordered"):
            raise RuleError(f"{rule.id}: correlation.type invalido: {kind!r}")
        if not corr.get("rules"):
            raise RuleError(f"{rule.id}: correlation.rules vazio")
        parse_span(corr.get("timespan", "5m"))
        if kind == "value_count" and not corr.get("field"):
            raise RuleError(f"{rule.id}: value_count exige correlation.field")
        if kind in ("event_count", "value_count"):
            thr = corr.get("threshold")
            if not isinstance(thr, dict) or not ({"gte", "gt"} & set(thr)):
                raise RuleError(f"{rule.id}: correlation.threshold exige 'gte' ou 'gt'")

    def feed(self, rule_id: str, event: Event) -> list[Alert]:
        """Registra o acerto e devolve alertas de correlacao disparados."""
        alerts: list[Alert] = []
        for rule in self.rules:
            corr = rule.correlation or {}
            if rule_id not in corr.get("rules", ()):
                continue
            group_by = list(corr.get("group_by") or ())
            key = (rule.id, tuple(str(event.get(n)) for n in group_by))
            window = parse_span(corr.get("timespan", "5m"))
            buf = self._windows[key]
            bisect.insort(buf, _Hit(rule_id, event), key=lambda h: h.event.timestamp)
            cutoff = event.timestamp - window
            while buf and buf[0].event.timestamp < cutoff:
                buf.pop(0)
            if event.timestamp < self._cooldown.get(key, event.timestamp):
                continue
            if self._threshold_met(rule, buf):
                alerts.append(self._make_alert(rule, buf, group_by, key))
                self._cooldown[key] = event.timestamp + window
                buf.clear()
        return alerts

    def _threshold_met(self, rule: Rule, hits: list[_Hit]) -> bool:
        """Diz se os acertos da janela atingem o limiar da regra.

        temporal_ordered nao usa threshold: a condicao e a sequencia completa
        das regras declaradas, na ordem.
        """
        corr = rule.correlation or {}
        kind = corr["type"]
        if kind == "temporal_ordered":
            wanted = list(corr.get("rules") or ())
            idx = 0
            for hit in hits:
                if idx < len(wanted) and hit.rule_id == wanted[idx]:
                    idx += 1
            return idx == len(wanted)

        thr = corr.get("threshold") or {}
        limit = int(thr["gt"]) + 1 if "gt" in thr else int(thr.get("gte", 0) or 0)
        if limit <= 0:
            raise RuleError(f"{rule.id}: threshold deve ser positivo")
        if kind == "event_count":
            return len(hits) >= limit
        field = corr["field"]
        distinct = {h.event.get(field) for h in hits if h.event.get(field) is not None}
        return len(distinct) >= limit

    @staticmethod
    def _make_alert(rule: Rule, hits: list[_Hit], group_by: list[str], key: tuple) -> Alert:
        """Monta o alerta de correlacao com contagem, janela e grupo."""
        corr = rule.correlation or {}
        last = hits[-1].event
        context: dict[str, Any] = {
            "count": len(hits),
            "timespan": str(corr.get("timespan", "5m")),
            "first_seen": hits[0].event.timestamp.isoformat(),
            "last_seen": last.timestamp.isoformat(),
            "user.name": last.get("user.name"),
            "source.ip": last.get("source.ip"),
            "host.name": last.get("host.name"),
        }
        if corr.get("field"):
            context["distinct_values"] = sorted(
                {str(h.event.get(corr["field"])) for h in hits
                 if h.event.get(corr["field"]) is not None}
            )
        return Alert(
            rule_id=rule.id,
            title=rule.title,
            severity=rule.level,
            event_ids=tuple(h.event.id for h in hits),
            tenant_id=last.tenant_id,
            group={name: str(last.get(name)) for name in group_by},
            tags=rule.tags,
            description=rule.description,
            context=context,
            created_at=last.timestamp,
            kind="correlation",
        )
