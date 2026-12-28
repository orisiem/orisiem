"""Registro explicito da ultima versao em producao (production-release.json)."""

from __future__ import annotations

import json
from dataclasses import asdict, dataclass
from pathlib import Path


@dataclass
class ProductionRelease:
    version: str
    installed_at: str = ""
    previous_version: str = ""
    backup_id: str = ""
    operation: str = "upgrade"
    tenant_id: str = "global"
    snapshot_id: str = ""

    def to_dict(self) -> dict:
        return asdict(self)


def read_production_release(path: str | Path) -> ProductionRelease | None:
    p = Path(path)
    if not p.exists():
        return None
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
    except (ValueError, OSError):
        return None
    if not isinstance(data, dict) or not data.get("version"):
        return None
    return ProductionRelease(
        version=str(data["version"]),
        installed_at=str(data.get("installed_at", "")),
        previous_version=str(data.get("previous_version", "")),
        backup_id=str(data.get("backup_id", "")),
        operation=str(data.get("operation", "upgrade")),
        tenant_id=str(data.get("tenant_id", "global")),
        snapshot_id=str(data.get("snapshot_id", "")),
    )


def write_production_release(path: str | Path, release: ProductionRelease) -> Path:
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    payload = {"schema": "ori.production.release/v1", **release.to_dict()}
    tmp = p.with_suffix(p.suffix + ".tmp")
    tmp.write_text(
        json.dumps(payload, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
    )
    tmp.replace(p)
    return p


def production_version(path: str | Path, fallback: str = "") -> str:
    record = read_production_release(path)
    return record.version if record else fallback