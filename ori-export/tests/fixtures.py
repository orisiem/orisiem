"""Dados sintéticos determinísticos para os testes do ori_export."""
from __future__ import annotations

from ori_export.models import Actor, Column, Dataset
from ori_export.profiles import PROFILES

SAMPLE_NAMES = ["alpha", "beta", "gamma", "delta"]


def _value(name: str, kind: str, index: int):
    if name == "timestamp" or name == "created_at" or name == "opened_at" or name == "last_seen":
        return f"2026-12-{(index % 28) + 1:02d}T10:{index % 60:02d}:00Z"
    if name == "src_ip":
        return f"10.20.{index % 250}.{(index * 7) % 250}"
    if name == "ip":
        return f"172.16.{index % 50}.{(index * 3) % 250}"
    if name == "user":
        return f"usuario{index}@corp.local"
    if name == "mitre":
        return f"T{1000 + (index % 50)}"
    if name == "severity":
        return ["baixa", "media", "alta", "critica"][index % 4]
    if name == "status":
        return ["novo", "em_analise", "fechado"][index % 3]
    if name == "outcome":
        return ["sucesso", "negado"][index % 2]
    if name in ("value", "share"):
        return round((index + 1) * 1.5, 2) if kind == "number" else index + 1
    if kind == "number":
        return index + 1
    return f"{name}-{SAMPLE_NAMES[index % len(SAMPLE_NAMES)]}-{index}"


def dataset_for(context: str, rows: int = 20, extra_column: bool = False) -> Dataset:
    profile = PROFILES[context]
    columns = list(profile.columns)
    if extra_column:
        columns.append(Column(name="campo_extra_secreto", label="Extra", sensitive=True))
    data = []
    for index in range(rows):
        row = {col.name: _value(col.name, col.kind, index) for col in profile.columns}
        if extra_column:
            row["campo_extra_secreto"] = f"segredo-{index}"
        data.append(row)
    return Dataset(name=profile.key, columns=columns, rows=data)


def actor(role: str = "lead", tenant: str = "t-001") -> Actor:
    return Actor(id="u-001", role=role, tenant_id=tenant, display_name="Flavia Teixeira")