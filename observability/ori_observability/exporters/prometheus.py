"""Exposição de métricas no formato de texto do Prometheus (conceito público)."""
from __future__ import annotations

import math
import re
from typing import Any, Dict, List

from ..registry import MetricsRegistry

_INVALID_NAME = re.compile(r"[^a-zA-Z0-9_:]")


def sanitize_name(name: str) -> str:
    cleaned = _INVALID_NAME.sub("_", name)
    if cleaned and cleaned[0].isdigit():
        cleaned = "_" + cleaned
    return cleaned


def escape_label_value(value: Any) -> str:
    return str(value).replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n")


def format_labels(labels: Dict[str, Any]) -> str:
    if not labels:
        return ""
    inner = ",".join(f'{sanitize_name(k)}="{escape_label_value(v)}"'
                     for k, v in sorted(labels.items()))
    return "{" + inner + "}"


def format_value(value: float) -> str:
    if value is None or (isinstance(value, float) and math.isnan(value)):
        return "NaN"
    if isinstance(value, float) and math.isinf(value):
        return "+Inf" if value > 0 else "-Inf"
    return f"{float(value):.12g}"


def render(registry: MetricsRegistry) -> str:
    lines: List[str] = []
    for family in registry.families_snapshot():
        metric_type = family["type"]
        name = sanitize_name(family["name"])
        if metric_type == "counter" and not name.endswith("_total"):
            name += "_total"
        help_text = (family.get("help") or "").replace("\\", "\\\\").replace("\n", " ")
        lines.append(f"# HELP {name} {help_text}")
        lines.append(f"# TYPE {name} {metric_type}")
        for series in family["series"]:
            labels = dict(series["labels"])
            if metric_type == "histogram":
                bounds = family.get("bounds") or []
                counts = series.get("counts") or []
                for bound, count in zip(bounds, counts):
                    bucket_labels = dict(labels)
                    bucket_labels["le"] = format_value(bound)
                    lines.append(f"{name}_bucket{format_labels(bucket_labels)} {int(count)}")
                inf_labels = dict(labels)
                inf_labels["le"] = "+Inf"
                lines.append(f"{name}_bucket{format_labels(inf_labels)} {int(series['count'])}")
                lines.append(f"{name}_sum{format_labels(labels)} {format_value(series['sum'])}")
                lines.append(f"{name}_count{format_labels(labels)} {int(series['count'])}")
            else:
                lines.append(f"{name}{format_labels(labels)} {format_value(series['value'])}")
    return "\n".join(lines) + "\n"