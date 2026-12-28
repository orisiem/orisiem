# ori_dfir/models.py
from __future__ import annotations

from dataclasses import dataclass, field

ROLES = ("lead_examiner", "analyst", "reviewer", "readonly")
SEVERITIES = ("info", "low", "medium", "high", "critical")
SOURCE_TYPES = ("disk", "memory", "network", "cloud", "logs")
CUSTODY_ACTIONS = (
    "registered", "verified_ok", "verified_mismatch", "verify_missing",
    "analyzed", "analyze_blocked_integrity", "working_copy_issued",
    "legal_hold_set", "legal_hold_released",
)


@dataclass(frozen=True)
class NormalizedEvent:
    """Evento normalizado: sempre com UTC e com o timestamp original preservado."""
    timestamp_utc: str
    timestamp_raw: str
    tz_offset_minutes: int
    source_type: str
    entity: str
    action: str
    description: str
    evidence_id: str
    artifact_id: str = ""
    raw_ref: str = ""

    def as_dict(self) -> dict:
        return {
            "timestamp_utc": self.timestamp_utc,
            "timestamp_raw": self.timestamp_raw,
            "tz_offset_minutes": self.tz_offset_minutes,
            "source_type": self.source_type,
            "entity": self.entity,
            "action": self.action,
            "description": self.description,
            "evidence_id": self.evidence_id,
            "artifact_id": self.artifact_id,
            "raw_ref": self.raw_ref,
        }