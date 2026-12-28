"""Marca de proveniência embutida em todo artefato exportado."""
from __future__ import annotations

import hashlib
import json
import uuid
from datetime import datetime, timezone
from typing import Any, Dict, Iterable, List, Optional, Sequence

from .models import Actor
from .version import PACKAGE, PRODUCT, SCHEMA, VERSION

MAX_FILTERS = 20
MAX_VALUE_LEN = 200


def now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def new_id() -> str:
    return uuid.uuid4().hex


def sanitize_filters(filters: Optional[Dict[str, Any]]) -> Dict[str, str]:
    if not filters:
        return {}
    clean: Dict[str, str] = {}
    for key in sorted(filters)[:MAX_FILTERS]:
        value = filters[key]
        if isinstance(value, (list, tuple, set)):
            value = ",".join(str(v) for v in list(value)[:20])
        text = str(value)
        clean[str(key)[:64]] = text[:MAX_VALUE_LEN]
    return clean


def _canonical(payload: Dict[str, Any]) -> bytes:
    return json.dumps(payload, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode("utf-8")


def build(
    *,
    export_id: str,
    actor: Actor,
    tenant_id: str,
    context: str,
    fmt: str,
    dataset_name: str,
    rows_requested: int,
    rows_exported: int,
    masked_fields: Sequence[str],
    masking_level: str,
    mode: str,
    filters: Optional[Dict[str, Any]] = None,
    generated_at: Optional[str] = None,
    sign: bool = True,
    job_id: Optional[str] = None,
) -> Dict[str, Any]:
    prov: Dict[str, Any] = {
        "schema": SCHEMA,
        "product": PRODUCT,
        "package": PACKAGE,
        "package_version": VERSION,
        "export_id": export_id,
        "generated_at": generated_at or now_iso(),
        "tenant_id": tenant_id,
        "actor_id": actor.id,
        "actor_name": actor.display_name or actor.id,
        "actor_role": actor.role,
        "context": context,
        "format": fmt,
        "dataset": dataset_name,
        "mode": mode,
        "rows_requested": rows_requested,
        "rows_exported": rows_exported,
        "masking_level": masking_level,
        "masked_fields": list(masked_fields),
        "filters": sanitize_filters(filters),
    }
    if job_id:
        prov["job_id"] = job_id
    if sign:
        prov["signature"] = hashlib.sha256(_canonical(prov)).hexdigest()
    return prov


def as_text(prov: Dict[str, Any], width: int = 110) -> str:
    """Proveniência em até 3 linhas legíveis para banners de arquivo."""
    filters = prov.get("filters") or {}
    filter_text = ", ".join(f"{k}={v}" for k, v in filters.items()) or "nenhum"
    masked = ", ".join(prov.get("masked_fields") or []) or "nenhum"
    sig = prov.get("signature", "")[:16]
    line1 = (
        f"{prov['product']} | {prov['context']} | export {prov['export_id'][:12]} | "
        f"{prov['rows_exported']} de {prov['rows_requested']} linhas | {prov['generated_at']} UTC"
    )
    line2 = (
        f"Exportado por {prov['actor_name']} ({prov['actor_role']}) | tenant {prov['tenant_id']} | "
        f"modo {prov['mode']} | {PACKAGE} {prov['package_version']}"
    )
    line3 = f"Filtros: {filter_text} | mascaramento {prov['masking_level']}: {masked} | assinatura {sig}"
    return "\n".join([line1, line2, line3])


def wrap(text: str, width: int = 110) -> List[str]:
    lines: List[str] = []
    for paragraph in str(text).split("\n"):
        if width <= 0:
            lines.append(paragraph)
            continue
        rest = paragraph
        while len(rest) > width:
            lines.append(rest[:width])
            rest = rest[width:]
        lines.append(rest)
    return lines


def json_meta(prov: Dict[str, Any]) -> str:
    return json.dumps(prov, ensure_ascii=False, sort_keys=True, indent=None)