# ori_discover/audit.py
"""Trilha de auditoria append-only com encadeamento por hash (SHA-256)."""
from __future__ import annotations

import getpass
import hashlib
import json
import os
import threading

from .models import canonical_json, utcnow

GENESIS_HASH = "0" * 64


class AuditError(RuntimeError):
    """Trilha de auditoria inconsistente."""


def _default_actor() -> str:
    try:
        return getpass.getuser()
    except Exception:  # pragma: no cover - ambiente sem usuário
        return "ori"


class AuditLogger:
    def __init__(self, path, *, tenant_id: str = "", actor: str = "", enabled: bool = True):
        self.path = str(path)
        self.tenant_id = str(tenant_id or "")
        self.actor = str(actor or _default_actor())
        self.enabled = bool(enabled)
        self._seq = 0
        self._last = GENESIS_HASH
        self._lock = threading.Lock()
        if self.enabled:
            directory = os.path.dirname(os.path.abspath(self.path))
            if directory:
                os.makedirs(directory, exist_ok=True)
            self._resume()

    def _resume(self) -> None:
        if not os.path.exists(self.path):
            return
        last = ""
        with open(self.path, "r", encoding="utf-8") as fh:
            for line in fh:
                if line.strip():
                    last = line
        if not last:
            return
        try:
            record = json.loads(last)
            self._seq = int(record.get("seq", 0))
            self._last = str(record.get("hash", GENESIS_HASH))
        except (ValueError, TypeError) as exc:
            raise AuditError(f"trilha de auditoria corrompida em {self.path}: {exc}") from exc

    def event(self, event: str, *, target: str = "", result: str = "ok", payload=None) -> dict:
        """Registra um evento; nunca recebe segredos (somente referências)."""
        with self._lock:
            seq = self._seq + 1
            body = {
                "seq": seq,
                "ts": utcnow(),
                "tenant_id": self.tenant_id,
                "actor": self.actor,
                "event": str(event),
                "target": str(target),
                "result": str(result),
                "payload": payload or {},
                "prev_hash": self._last,
            }
            digest = hashlib.sha256(canonical_json(body).encode("utf-8")).hexdigest()
            record = dict(body)
            record["hash"] = digest
            if self.enabled:
                line = json.dumps(record, ensure_ascii=False, sort_keys=True, default=str)
                with open(self.path, "a", encoding="utf-8") as fh:
                    fh.write(line + "\n")
                    fh.flush()
                    os.fsync(fh.fileno())
            self._seq = seq
            self._last = digest
            return record


def verify_audit_file(path: str) -> dict:
    """Verifica integridade e encadeamento da trilha de auditoria."""
    prev = GENESIS_HASH
    count = 0
    try:
        fh = open(path, "r", encoding="utf-8")
    except OSError as exc:
        return {"ok": False, "records": 0, "broken_at": None, "reason": f"arquivo ilegível: {exc}"}
    with fh:
        for line in fh:
            if not line.strip():
                continue
            count += 1
            try:
                record = json.loads(line)
            except ValueError:
                return {"ok": False, "records": count - 1, "broken_at": None,
                        "reason": "linha não é JSON válido"}
            if not isinstance(record, dict):
                return {"ok": False, "records": count - 1, "broken_at": None,
                        "reason": "registro não é um objeto JSON"}
            claimed = record.get("hash")
            body = {k: v for k, v in record.items() if k != "hash"}
            if body.get("prev_hash") != prev:
                return {"ok": False, "records": count - 1, "broken_at": body.get("seq"),
                        "reason": "encadeamento quebrado (prev_hash divergente)"}
            if int(body.get("seq", -1)) != count:
                return {"ok": False, "records": count - 1, "broken_at": body.get("seq"),
                        "reason": "sequência fora de ordem"}
            expected = hashlib.sha256(canonical_json(body).encode("utf-8")).hexdigest()
            if expected != claimed:
                return {"ok": False, "records": count - 1, "broken_at": body.get("seq"),
                        "reason": "hash do registro divergente (conteúdo alterado)"}
            prev = claimed
    return {"ok": True, "records": count, "broken_at": None, "reason": ""}