# ori_vulnscan/ratelimit.py
"""Limitador de taxa (token bucket) com relogio injetavel."""
from __future__ import annotations

import time


class TokenBucket:
    def __init__(self, rate: float, burst: int | None = None,
                 clock=time.monotonic, sleep=time.sleep):
        if rate <= 0:
            raise ValueError("rate deve ser positivo")
        self.rate = float(rate)
        self.burst = float(burst or max(1, int(rate // 4)))
        self.tokens = self.burst
        self.clock = clock
        self.sleep = sleep
        self.last = clock()

    def acquire(self, tokens: float = 1.0) -> None:
        while True:
            now = self.clock()
            elapsed = now - self.last
            self.last = now
            self.tokens = min(self.burst, self.tokens + elapsed * self.rate)
            if self.tokens >= tokens:
                self.tokens -= tokens
                return
            self.sleep((tokens - self.tokens) / self.rate)