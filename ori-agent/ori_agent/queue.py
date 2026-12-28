"""Fila local durável (SQLite WAL) com store-and-forward e lote comprimido."""

from __future__ import annotations

import gzip
import json
import os
import shutil
import sqlite3
import threading
import time
from pathlib import Path
from typing import Any, Callable, Iterable

SCHEMA = """
CREATE TABLE IF NOT EXISTS queue (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    ts              REAL    NOT NULL,
    n_events        INTEGER NOT NULL,
    n_bytes         INTEGER NOT NULL,
    body            BLOB    NOT NULL,
    attempts        INTEGER NOT NULL DEFAULT 0,
    next_attempt_at REAL    NOT NULL DEFAULT 0,
    state           TEXT    NOT NULL DEFAULT 'ready'
);
CREATE INDEX IF NOT EXISTS idx_queue_ready ON queue(state, next_attempt_at, id);
CREATE TABLE IF NOT EXISTS counters (
    name  TEXT PRIMARY KEY,
    value INTEGER NOT NULL
);
"""

MAX_ATTEMPTS = 8
GZIP_LEVEL = 6


class DurableQueue:
    """Fila em disco: sobrevive a reboot e a queda de energia."""

    def __init__(
        self,
        path: str | os.PathLike,
        max_bytes: int = 500 * 1024 * 1024,
        min_free_mb: int = 200,
    ) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.max_bytes = int(max_bytes)
        self.min_free_mb = int(min_free_mb)
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(
            str(self.path), timeout=30.0, isolation_level=None, check_same_thread=False
        )
        self._conn.execute("PRAGMA journal_mode=WAL")
        self._conn.execute("PRAGMA synchronous=FULL")
        self._conn.execute("PRAGMA busy_timeout=30000")
        self._conn.executescript(SCHEMA)
        try:
            os.chmod(self.path, 0o600)
        except OSError:
            pass

    # ------------------------------------------------------------- contadores
    def _bump(self, name: str, delta: int) -> None:
        self._conn.execute(
            "INSERT INTO counters(name, value) VALUES(?, ?) "
            "ON CONFLICT(name) DO UPDATE SET value = value + excluded.value",
            (name, int(delta)),
        )

    def counter(self, name: str) -> int:
        row = self._conn.execute("SELECT value FROM counters WHERE name=?", (name,)).fetchone()
        return int(row[0]) if row else 0

    # ---------------------------------------------------------------- limites
    def _depth_bytes(self) -> int:
        row = self._conn.execute(
            "SELECT COALESCE(SUM(n_bytes), 0) FROM queue WHERE state='ready'"
        ).fetchone()
        return int(row[0] or 0)

    def _free_mb(self) -> int:
        try:
            return shutil.disk_usage(self.path.parent).free // (1024 * 1024)
        except OSError:
            return 0

    def _enforce_limits(self, incoming: int) -> int:
        """Descarta os lotes mais antigos até caber. Retorna eventos descartados."""
        dropped = 0
        while True:
            fits_size = self._depth_bytes() + incoming <= self.max_bytes
            fits_disk = self._free_mb() >= self.min_free_mb
            if fits_size and fits_disk:
                return dropped
            row = self._conn.execute(
                "SELECT id, n_events FROM queue WHERE state='ready' ORDER BY id LIMIT 1"
            ).fetchone()
            if row is None:
                return dropped
            self._conn.execute("DELETE FROM queue WHERE id=?", (row[0],))
            self._bump("dropped_events", row[1])
            dropped += int(row[1])

    # ---------------------------------------------------------------- escrita
    def enqueue(self, body: bytes, n_events: int, now: float | None = None) -> int:
        now = time.time() if now is None else float(now)
        with self._lock:
            self._enforce_limits(len(body))
            cur = self._conn.execute(
                "INSERT INTO queue(ts, n_events, n_bytes, body) VALUES(?,?,?,?)",
                (now, int(n_events), len(body), sqlite3.Binary(body)),
            )
            return int(cur.lastrowid)

    # ---------------------------------------------------------------- leitura
    def take(self, limit: int = 8, now: float | None = None) -> list[dict[str, Any]]:
        now = time.time() if now is None else float(now)
        with self._lock:
            rows = self._conn.execute(
                "SELECT id, ts, n_events, n_bytes, body, attempts FROM queue "
                "WHERE state='ready' AND next_attempt_at <= ? ORDER BY id LIMIT ?",
                (now, int(limit)),
            ).fetchall()
        return [
            {
                "id": r[0], "ts": r[1], "n_events": r[2],
                "n_bytes": r[3], "body": bytes(r[4]), "attempts": r[5],
            }
            for r in rows
        ]

    def ack(self, batch_id: int) -> None:
        with self._lock:
            self._conn.execute("DELETE FROM queue WHERE id=?", (int(batch_id),))
            self._bump("acked_batches", 1)

    def retry(self, batch_id: int, delay: float, now: float | None = None) -> str:
        now = time.time() if now is None else float(now)
        with self._lock:
            row = self._conn.execute(
                "SELECT attempts, n_events FROM queue WHERE id=?", (int(batch_id),)
            ).fetchone()
            if row is None:
                return "missing"
            attempts = int(row[0]) + 1
            if attempts >= MAX_ATTEMPTS:
                self._conn.execute(
                    "UPDATE queue SET state='dead', attempts=? WHERE id=?",
                    (attempts, int(batch_id)),
                )
                self._bump("dead_letter_events", int(row[1]))
                return "dead"
            self._conn.execute(
                "UPDATE queue SET attempts=?, next_attempt_at=? WHERE id=?",
                (attempts, now + float(delay), int(batch_id)),
            )
            return "retry"

    def release(self, batch_id: int) -> None:
        """Devolve o lote à fila sem penalizar tentativas (ex.: divisão de lote)."""
        with self._lock:
            self._conn.execute(
                "UPDATE queue SET next_attempt_at=0 WHERE id=?", (int(batch_id),)
            )

    def purge_dead(self) -> int:
        with self._lock:
            cur = self._conn.execute("DELETE FROM queue WHERE state='dead'")
            return int(cur.rowcount or 0)

    # ------------------------------------------------------------------ stats
    def stats(self) -> dict[str, Any]:
        with self._lock:
            ready = self._conn.execute(
                "SELECT COUNT(*), COALESCE(SUM(n_events),0), COALESCE(SUM(n_bytes),0), MIN(ts) "
                "FROM queue WHERE state='ready'"
            ).fetchone()
            dead = self._conn.execute(
                "SELECT COUNT(*), COALESCE(SUM(n_events),0) FROM queue WHERE state='dead'"
            ).fetchone()
        oldest = float(ready[3]) if ready[3] is not None else None
        return {
            "depth_batches": int(ready[0]),
            "depth_events": int(ready[1]),
            "depth_bytes": int(ready[2]),
            "oldest_ts": oldest,
            "oldest_age_seconds": round(time.time() - oldest, 3) if oldest else 0.0,
            "dead_batches": int(dead[0]),
            "dead_events": int(dead[1]),
            "dropped_events_total": self.counter("dropped_events"),
            "dead_letter_events_total": self.counter("dead_letter_events"),
            "acked_batches_total": self.counter("acked_batches"),
        }

    def close(self) -> None:
        with self._lock:
            self._conn.close()


class Batcher:
    """Acumula eventos e devolve um lote NDJSON comprimido quando atinge o limite."""

    def __init__(
        self,
        batch_bytes: int,
        batch_events: int,
        flush_seconds: float,
        on_flush: Callable[[bytes, int], None],
    ) -> None:
        self.batch_bytes = int(batch_bytes)
        self.batch_events = int(batch_events)
        self.flush_seconds = float(flush_seconds)
        self.on_flush = on_flush
        self._lines: list[bytes] = []
        self._size = 0
        self._last = time.time()
        self._lock = threading.Lock()

    def add(self, event: dict[str, Any]) -> bool:
        line = json.dumps(event, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        with self._lock:
            self._lines.append(line)
            self._size += len(line) + 1
            return self._should_flush()

    def _should_flush(self) -> bool:
        if not self._lines:
            return False
        return (
            self._size >= self.batch_bytes
            or len(self._lines) >= self.batch_events
            or (time.time() - self._last) >= self.flush_seconds
        )

    def maybe_flush(self, force: bool = False) -> bool:
        with self._lock:
            if not self._lines:
                return False
            if not force and not self._should_flush():
                return False
            lines, self._lines, self._size = self._lines, [], 0
            self._last = time.time()
        payload = b"\n".join(lines) + b"\n"
        self.on_flush(gzip.compress(payload, GZIP_LEVEL), len(lines))
        return True

    def pending(self) -> int:
        with self._lock:
            return len(self._lines)


def read_batch_events(body: bytes) -> Iterable[dict[str, Any]]:
    """Descomprime um lote e devolve os eventos (usado em teste e diagnóstico)."""
    for line in gzip.decompress(body).splitlines():
        if line.strip():
            yield json.loads(line.decode("utf-8"))