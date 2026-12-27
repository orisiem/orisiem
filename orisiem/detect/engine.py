"""Orquestracao da deteccao por evento."""
from __future__ import annotations

from ..models import Alert, Event
from .correlation import Correlator
from .rule import Rule


class Engine:
    """Avalia regras de deteccao e alimenta a correlacao temporal."""

    def __init__(self, rules: list[Rule]):
        self._detections = [r for r in rules if not r.is_correlation and r.enabled]
        self._correlator = Correlator(rules)

    def process(self, event: Event) -> list[Alert]:
        """Devolve os alertas disparados pelo evento (deteccao + correlacao)."""
        alerts: list[Alert] = []
        for rule in self._detections:
            if not rule.matches(event):
                continue
            if rule.alert:
                alerts.append(rule.alert_for(event))
            alerts.extend(self._correlator.feed(rule.id, event))
        return alerts
