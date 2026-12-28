# ori_discover/ratelimit.py
"""Limitador de taxa para varredura educada (intervalo fixo por operação)."""
from __future__ import annotations

import time


class RateLimiter:
    def __init__(self, rate_per_second, *, sleep=time.sleep, now=time.monotonic):
        if rate_per_second is None or float(rate_per_second) <= 0:
            raise ValueError("rate_per_second deve ser > 0")
        self.interval = 1.0 / float(rate_per_second)
        self._sleep = sleep
        self._now = now
        self._next = 0.0
        self.waits = 0

    def acquire(self) -> float:
        """Reserva uma operação; dorme apenas o necessário para respeitar o limite."""
        current = self._now()
        waited = 0.0
        if current < self._next:
            waited = self._next - current
            self._sleep(waited)
            self.waits += 1
            current = max(current, self._next)
        self._next = current + self.interval
        return waited