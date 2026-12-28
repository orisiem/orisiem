"""Trilha de auditoria local append-only, encadeada por hash."""

from __future__ import annotations

import hashlib
import json
import os
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

GENESIS = "0" * 64
_EMPTY_HASH = hashlib.sha256(b"").hexdigest()


def _iso(ts: float) -> str:
    dt = datetime.fromtimestamp(ts, tz=timezone.utc)
    return dt.strftime("%Y-%m-%dT%H:%M:%S.") + f"{dt.microsecond // 1000:03d}Z"


class AuditLog:
    """Cada linha carrega o hash da anterior. Apagar ou editar o meio é detectável."""

    def __init__(self, path: str | os.PathLike) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._last_hash = self._read_last_hash()

    def _read_last_hash(self) -> str:
        if not self.path.is_file():
            return GENESIS
        last = GENESIS
        try:
            with self.path.open("r", encoding="utf-8") as fh:
                for line in fh:
                    line = line.strip()
                    if line:
                        last = json.loads(line).get("hash", last)
        except (OSError, json.JSONDecodeError):
            return GENESIS
        return last

    @staticmethod
    def _digest(prev_hash: str, entry: dict[str, Any]) -> str:
        payload = {k: v for k, v in entry.items() if k != "hash"}
        payload["prev_hash"] = prev_hash
        raw = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
        return hashlib.sha256(raw.encode("utf-8")).hexdigest()

    def record(
        self,
        actor: str,
        action: str,
        target: str,
        result: str,
        detail: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        now = time.time()
        with self._lock:
            entry: dict[str, Any] = {
                "ts": _iso(now),
                "ts_epoch": round(now, 3),
                "actor": str(actor),
                "action": str(action),
                "target": str(target),
                "result": str(result),
                "detail": detail or {},
                "prev_hash": self._last_hash,
            }
            entry["hash"] = self._digest(self._last_hash, entry)
            line = json.dumps(entry, ensure_ascii=False, separators=(",", ":")) + "\n"
            fd = os.open(self.path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
            try:
                os.write(fd, line.encode("utf-8"))
                os.fsync(fd)
            finally:
                os.close(fd)
            self._last_hash = entry["hash"]
            return entry

    def verify(self) -> tuple[bool, int, str | None]:
        """Retorna (íntegro, linhas_lidas, motivo_da_falha)."""
        if not self.path.is_file():
            return True, 0, None
        prev = GENESIS
        count = 0
        with self.path.open("r", encoding="utf-8") as fh:
            for index, line in enumerate(fh, start=1):
                line = line.strip()
                if not line:
                    continue
                try:
                    entry = json.loads(line)
                except json.JSONDecodeError:
                    return False, count, f"linha {index} não é JSON válido"
                if entry.get("prev_hash") != prev:
                    return False, count, f"linha {index} quebra o encadeamento"
                expected = self._digest(prev, entry)
                if entry.get("hash") != expected:
                    return False, count, f"linha {index} com hash divergente"
                prev = entry["hash"]
                count += 1
        return True, count, None