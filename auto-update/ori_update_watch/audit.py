"""Auditoria encadeada por hash (append-only, verificavel)."""

from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

GENESIS = "0" * 64


def _canonical(payload: Any) -> str:
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


class AuditChain:
    def __init__(self, path: str | Path, tenant_id: str = "global") -> None:
        self.path = Path(path)
        self.tenant_id = tenant_id
        self.path.parent.mkdir(parents=True, exist_ok=True)

    def records(self) -> list[dict[str, Any]]:
        if not self.path.exists():
            return []
        out: list[dict[str, Any]] = []
        with self.path.open("r", encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if line:
                    out.append(json.loads(line))
        return out

    @staticmethod
    def _hash(record: dict[str, Any]) -> str:
        body = "|".join(
            [
                record["prev_hash"],
                record["action"],
                _canonical(record["payload"]),
                record["ts"],
                str(record["seq"]),
                record.get("tenant_id", ""),
            ]
        )
        return hashlib.sha256(body.encode("utf-8")).hexdigest()

    def append(self, action: str, payload: dict[str, Any]) -> dict[str, Any]:
        records = self.records()
        prev = records[-1]["hash"] if records else GENESIS
        seq = (records[-1]["seq"] + 1) if records else 1
        record = {
            "seq": seq,
            "ts": datetime.now(timezone.utc).isoformat(),
            "tenant_id": self.tenant_id,
            "action": action,
            "payload": payload,
            "prev_hash": prev,
        }
        record["hash"] = self._hash(record)
        with self.path.open("a", encoding="utf-8") as fh:
            fh.write(_canonical(record) + "\n")
        return record

    def verify(self) -> bool:
        prev = GENESIS
        for record in self.records():
            if record.get("prev_hash") != prev:
                return False
            if record.get("hash") != self._hash(record):
                return False
            prev = record["hash"]
        return True