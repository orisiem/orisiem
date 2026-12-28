"""Coletor neutro de proteção de endpoint: estado e eventos da solução instalada.

Não há motor próprio e nenhum nome de fabricante no código. A solução instalada
é lida por contrato neutro:
  - arquivo de eventos JSONL (`events_path`);
  - arquivo de estado JSON (`status_path`).
A tradução do formato proprietário para este contrato é responsabilidade de um
mapeamento externo, carregado por configuração — fora do repositório.
"""

from __future__ import annotations

import json
from typing import Any, Iterator

from .base import Collector, CollectorContext, FileTailer, raw_field

EVENT_TYPES = {
    "detection": ("av_detection", 8),
    "scan": ("av_scan", 3),
    "update": ("av_update", 3),
    "status": ("av_status", 3),
}

PROVIDERS = ("none", "file_events")


class AvCollector(Collector):
    name = "av"
    capabilities = ("av_status", "av_events")

    def __init__(self, ctx: CollectorContext) -> None:
        super().__init__(ctx)
        self._provider = "none"
        self._tailer: FileTailer | None = None
        self._status_path: str | None = None
        self._status_interval = 300.0
        self._last_status = 0.0
        self._last_fingerprint: str | None = None

    def on_configure(self) -> None:
        self._provider = str(self.cfg_get("provider", "none"))
        if self._provider not in PROVIDERS:
            self.record_error(f"provedor desconhecido: {self._provider}")
            self._provider = "none"
        events_path = self.cfg_get("events_path")
        self._tailer = (
            FileTailer(
                str(events_path), self.ctx.state,
                read_from_end=bool(self.cfg_get("read_from_end", True)),
                max_line_bytes=int(self.cfg_get("max_line_bytes", 8192)),
                key=f"av:events:{events_path}",
            )
            if events_path
            else None
        )
        self._status_path = str(self.cfg_get("status_path")) if self.cfg_get("status_path") else None
        self._status_interval = max(10.0, float(self.cfg_get("status_interval_seconds", 300)))
        self._poll_seconds = max(0.2, float(self.cfg_get("poll_seconds", 30.0)))

    # ---------------------------------------------------------------- interno
    def _status_event(self, status: dict[str, Any]) -> dict[str, Any]:
        state = str(status.get("state") or "unknown")
        signature_age = status.get("signature_age_hours")
        severity = 3
        if state not in ("active", "enabled", "ok"):
            severity = 7
        if isinstance(signature_age, (int, float)) and signature_age > 168:
            severity = max(severity, 5)
        return {
            "category": "security_tool",
            "module": "av",
            "action": "av_status",
            "source": "av_status",
            "severity": severity,
            "ts": self.ctx.now(),
            "status": {
                "state": state,
                "signature_age_hours": signature_age,
                "last_scan_ts": status.get("last_scan_ts"),
                "real_time_enabled": status.get("real_time_enabled"),
                "product_class": status.get("product_class", "endpoint_protection"),
            },
            "labels": {"collector": "av", "provider": self._provider},
        }

    def _event_body(self, record: dict[str, Any]) -> dict[str, Any] | None:
        kind = str(record.get("type") or "").lower()
        if kind not in EVENT_TYPES:
            return None
        action, severity = EVENT_TYPES[kind]
        if record.get("severity") is not None:
            try:
                severity = int(record["severity"])
            except (TypeError, ValueError):
                pass
        raw_message = record.get("message") or record.get("threat") or ""
        body: dict[str, Any] = {
            "category": "security_tool",
            "module": "av",
            "action": action,
            "source": "av_events",
            "severity": severity,
            "ts": self.ctx.now(),
            "raw": raw_field(str(raw_message)),
            "labels": {
                "collector": "av",
                "provider": self._provider,
                "event_type": kind,
            },
        }
        if record.get("ts"):
            try:
                body["ts"] = float(record["ts"])
            except (TypeError, ValueError):
                pass
        if record.get("path"):
            body["file"] = {"path": str(record["path"])}
        if record.get("user"):
            body["user"] = {"name": str(record["user"])}
        if record.get("threat"):
            body["labels"]["threat"] = str(record["threat"])[:120]
        if record.get("state"):
            body["status"] = {"state": str(record["state"])}
        if record.get("scan_type"):
            body["labels"]["scan_type"] = str(record["scan_type"])[:40]
        if record.get("signature_age_hours") is not None:
            body.setdefault("status", {})["signature_age_hours"] = record["signature_age_hours"]
        return body

    # ----------------------------------------------------------------- coleta
    def collect(self) -> Iterator[dict[str, Any]]:
        if self._provider == "none":
            return

        if self._tailer is not None:
            result = self._tailer.read()
            for line in result.lines:
                try:
                    record = json.loads(line)
                except json.JSONDecodeError:
                    self.bump("malformed")
                    continue
                if not isinstance(record, dict):
                    continue
                body = self._event_body(record)
                if body is not None:
                    self.bump("events")
                    yield body

        if self._status_path:
            now = self.ctx.now()
            if now - self._last_status >= self._status_interval:
                try:
                    with open(self._status_path, "r", encoding="utf-8") as fh:
                        status = json.load(fh)
                except (OSError, json.JSONDecodeError) as exc:
                    self.record_error(f"status ilegível: {exc}")
                    return
                if not isinstance(status, dict):
                    return
                fingerprint = json.dumps(status, sort_keys=True, ensure_ascii=False)
                self._last_status = now
                if fingerprint == self._last_fingerprint:
                    return
                self._last_fingerprint = fingerprint
                self.bump("status")
                yield self._status_event(status)

    def health(self) -> dict[str, Any]:
        base = super().health()
        if base["detail"] == "ok":
            base["detail"] = f"provider={self._provider}"
        return base