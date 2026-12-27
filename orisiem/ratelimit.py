"""Limitador de taxa em memoria (janela fixa por chave)."""
from __future__ import annotations

import threading
import time


class FixedWindowLimiter:
    """Permite `limit` eventos por `window` segundos, por chave.

    `limit <= 0` desliga o limitador. O relogio e injetavel (`now`) para teste.
    """

    def __init__(self, limit: int, window: float = 60.0):
        self.limit = int(limit)
        self.window = float(window)
        self._hits: dict[str, tuple[float, int]] = {}
        self._lock = threading.Lock()

    def allow(self, key: str, now: float | None = None) -> bool:
        """True se a chave ainda pode fazer a requisicao nesta janela."""
        if self.limit <= 0:
            return True
        moment = time.monotonic() if now is None else float(now)
        with self._lock:
            start, count = self._hits.get(key, (moment, 0))
            if moment - start >= self.window:
                start, count = moment, 0
            if count >= self.limit:
                self._hits[key] = (start, count)
                return False
            self._hits[key] = (start, count + 1)
            return True
