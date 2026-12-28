"""Modelo de dados do ori_export (sem dependências externas)."""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

FORMATS = ("csv", "json", "jsonl", "txt", "html", "svg", "png", "xlsx")

EXTENSIONS = {
    "csv": "csv", "json": "json", "jsonl": "jsonl", "txt": "txt",
    "html": "html", "svg": "svg", "png": "png", "xlsx": "xlsx",
}

MIME = {
    "csv": "text/csv; charset=utf-8",
    "json": "application/json; charset=utf-8",
    "jsonl": "application/x-ndjson; charset=utf-8",
    "txt": "text/plain; charset=utf-8",
    "html": "text/html; charset=utf-8",
    "svg": "image/svg+xml",
    "png": "image/png",
    "xlsx": "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
}


class ExportError(Exception):
    """Erro de exportação com código estável para a API/console."""

    def __init__(self, code: str, message: str, details: Optional[dict] = None):
        super().__init__(f"[{code}] {message}")
        self.code = code
        self.message = message
        self.details = details or {}


class ExportDenied(ExportError):
    """Exportação bloqueada por política (tenant, papel, formato, teto)."""


@dataclass(frozen=True)
class Column:
    name: str
    label: str = ""
    kind: str = "text"          # text | number | datetime | bool
    sensitive: bool = False

    def __post_init__(self):
        if not self.label:
            object.__setattr__(self, "label", self.name.replace("_", " ").strip().capitalize())


@dataclass(frozen=True)
class Actor:
    id: str
    role: str
    tenant_id: str
    display_name: str = ""


@dataclass
class Dataset:
    name: str
    columns: List[Column]
    rows: List[Dict[str, Any]]


@dataclass
class ExportRequest:
    actor: Actor
    context: str
    dataset: Dataset
    fmt: str
    filters: Dict[str, Any] = field(default_factory=dict)
    title: str = ""
    tenant_id: Optional[str] = None
    options: Dict[str, Any] = field(default_factory=dict)


@dataclass
class Download:
    filename: str
    mime: str
    content: bytes
    sha256: str
    size_bytes: int


@dataclass
class ExportResult:
    export_id: str
    context: str
    fmt: str
    mode: str                    # "sync" | "async"
    status: str                  # "completed" | "queued"
    filename: str
    mime: str
    content: Optional[bytes] = None
    job_id: Optional[str] = None
    download_token: Optional[str] = None
    rows_requested: int = 0
    rows_exported: int = 0
    masked_fields: List[str] = field(default_factory=list)
    provenance: Dict[str, Any] = field(default_factory=dict)
    audit_id: str = ""
    size_bytes: int = 0
    content_sha256: str = ""
    warnings: List[str] = field(default_factory=list)