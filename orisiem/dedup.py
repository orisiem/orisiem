"""Chave de deduplicacao de alertas."""
from __future__ import annotations

import hashlib
from datetime import datetime


def dedup_key(tenant_id: str, rule_id: str, entity: str,
              when: datetime, bucket_seconds: int = 3600) -> str:
    """Mesma regra + entidade + bucket de tempo gera a mesma chave."""
    bucket = int(when.timestamp() // bucket_seconds)
    raw = f"{tenant_id}|{rule_id}|{entity}|{bucket}"
    return hashlib.sha256(raw.encode()).hexdigest()[:24]
