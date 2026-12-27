"""Persistência de casos e trilha de auditoria encadeada por hash (SHA-256)."""
from __future__ import annotations

import hashlib
import json
import re
from datetime import datetime, timezone
from pathlib import Path

from .models import iso

_SAFE = re.compile(r"[^A-Za-z0-9_.-]")


def _hash_body(body: dict) -> str:
    blob = json.dumps(body, sort_keys=True, ensure_ascii=False).encode("utf-8")
    return hashlib.sha256(blob).hexdigest()


class CaseStore:
    def __init__(self, root: str | Path = ".ori_rca") -> None:
        self.root = Path(root)
        (self.root / "cases").mkdir(parents=True, exist_ok=True)
        (self.root / "audit").mkdir(parents=True, exist_ok=True)

    # -- caminhos --------------------------------------------------------
    def _case_dir(self, case_id: str) -> Path:
        safe = _SAFE.sub("_", str(case_id))
        path = self.root / "cases" / safe
        path.mkdir(parents=True, exist_ok=True)
        return path

    def _audit_path(self, case_id: str) -> Path:
        return self.root / "audit" / f"{_SAFE.sub('_', str(case_id))}.jsonl"

    # -- RCA -------------------------------------------------------------
    def save_rca(self, case_id: str, payload: dict) -> Path:
        target = self._case_dir(case_id) / "rca.json"
        tmp = target.with_suffix(".json.tmp")
        tmp.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
        tmp.replace(target)
        return target

    def load_rca(self, case_id: str) -> dict | None:
        target = self._case_dir(case_id) / "rca.json"
        if not target.exists():
            return None
        return json.loads(target.read_text(encoding="utf-8"))

    def list_cases(self) -> list[dict]:
        out: list[dict] = []
        for folder in sorted((self.root / "cases").iterdir()):
            if not (folder.is_dir() and (folder / "rca.json").exists()):
                continue
            data = json.loads((folder / "rca.json").read_text(encoding="utf-8"))
            top = (data.get("hypotheses") or [{}])[0]
            out.append({
                "case_id": data.get("case_id", folder.name),
                "generated_at": data.get("generated_at"),
                "top_hypothesis": top.get("title"),
                "top_score": top.get("score"),
            })
        return out

    # -- ações -----------------------------------------------------------
    def save_actions(self, case_id: str, actions: list[dict]) -> Path:
        target = self._case_dir(case_id) / "actions.json"
        tmp = target.with_suffix(".json.tmp")
        tmp.write_text(json.dumps(actions, ensure_ascii=False, indent=2), encoding="utf-8")
        tmp.replace(target)
        return target

    def load_actions(self, case_id: str) -> list[dict]:
        target = self._case_dir(case_id) / "actions.json"
        if not target.exists():
            return []
        return json.loads(target.read_text(encoding="utf-8"))

    # -- auditoria -------------------------------------------------------
    def append_audit(self, case_id: str, actor: str, action: str, payload: dict) -> dict:
        path = self._audit_path(case_id)
        entries = self.read_audit(case_id)
        prev = entries[-1]["hash"] if entries else "GENESIS"
        body = {
            "seq": len(entries) + 1,
            "ts": iso(datetime.now(timezone.utc)),
            "actor": actor,
            "action": action,
            "payload": payload,
            "prev": prev,
        }
        entry = dict(body, hash=_hash_body(body))
        with path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(entry, ensure_ascii=False) + "\n")
        return entry

    def read_audit(self, case_id: str) -> list[dict]:
        path = self._audit_path(case_id)
        if not path.exists():
            return []
        entries = []
        for line in path.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if line:
                entries.append(json.loads(line))
        return entries

    def verify_audit(self, case_id: str) -> bool:
        prev = "GENESIS"
        for entry in self.read_audit(case_id):
            body = {k: entry.get(k) for k in ("seq", "ts", "actor", "action", "payload", "prev")}
            if entry.get("prev") != prev or entry.get("hash") != _hash_body(body):
                return False
            prev = entry["hash"]
        return True
