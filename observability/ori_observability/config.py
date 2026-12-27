"""Configuração do módulo de observabilidade (env ORI_OBS_*)."""
from __future__ import annotations

import os
from dataclasses import dataclass, fields
from typing import Any, Dict, Mapping, Optional


def _as_bool(value: Any, default: bool = False) -> bool:
    if value is None:
        return default
    return str(value).strip().lower() in ("1", "true", "yes", "on", "sim")


def _as_int(value: Any, default: int) -> int:
    try:
        return int(str(value).strip())
    except (TypeError, ValueError):
        return default


def _as_float(value: Any, default: float) -> float:
    try:
        return float(str(value).strip())
    except (TypeError, ValueError):
        return default


@dataclass
class ObservabilityConfig:
    service_name: str = "ori-siem"
    environment: str = "dev"
    version: str = "1.0.0"
    trace_retention_seconds: int = 900
    trace_max_items: int = 2000
    trace_sample_rate: float = 1.0
    eps_window_seconds: int = 60
    metrics_max_series_per_metric: int = 2000
    slo_window_seconds: int = 86400
    alert_cooldown_seconds: int = 600
    history_max_points: int = 720
    http_enabled: bool = False
    http_host: str = "127.0.0.1"
    http_port: int = 9464
    otlp_enabled: bool = False
    otlp_endpoint: str = ""
    otlp_timeout_seconds: float = 5.0
    disk_path: str = "/"
    console_dir: str = ""

    @classmethod
    def from_env(cls, env: Optional[Mapping[str, str]] = None) -> "ObservabilityConfig":
        source = os.environ if env is None else env
        defaults = cls()
        values: Dict[str, Any] = {}
        for item in fields(cls):
            raw = source.get("ORI_OBS_" + item.name.upper())
            if raw is None:
                continue
            current = getattr(defaults, item.name)
            if isinstance(current, bool):
                values[item.name] = _as_bool(raw, current)
            elif isinstance(current, int):
                values[item.name] = _as_int(raw, current)
            elif isinstance(current, float):
                values[item.name] = _as_float(raw, current)
            else:
                values[item.name] = str(raw)
        return cls(**values)

    def to_public_dict(self) -> Dict[str, Any]:
        return {
            "service_name": self.service_name, "environment": self.environment,
            "version": self.version, "trace_retention_seconds": self.trace_retention_seconds,
            "trace_max_items": self.trace_max_items, "eps_window_seconds": self.eps_window_seconds,
            "slo_window_seconds": self.slo_window_seconds, "http_enabled": self.http_enabled,
            "http_host": self.http_host, "http_port": self.http_port,
            "otlp_enabled": self.otlp_enabled,
        }