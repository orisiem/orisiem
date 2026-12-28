"""Coletor de log de eventos do sistema operacional (conceitual no protótipo).

No Linux/macOS o backend é um canal em arquivo JSONL com o mesmo formato lógico
(`sim_path`). No Windows o backend nativo (API de eventos do sistema) está
declarado em `WindowsNativeBackend`, ainda não implementado nesta fase.
"""

from __future__ import annotations

import json
from typing import Any, Iterator

from .base import Collector, CollectorContext, FileTailer, raw_field

LEVEL_TO_SEVERITY = {1: 9, 2: 7, 3: 5, 4: 3, 5: 2}

# Mapa neutro de IDs de evento do sistema operacional para ação semântica.
EVENT_ID_ACTIONS = {
    4624: "logon",
    4625: "logon_failed",
    4688: "process_start",
    4720: "user_created",
    4728: "group_member_added",
    7045: "service_install",
}


class WindowsNativeBackend:
    """Interface conceitual do backend nativo de eventos do sistema operacional.

    Implementação futura: abrir canal de evento, assinar eventos com filtro
    (canal + IDs + nível) e converter cada registro para o dicionário lógico
    usado por `WindowsEventCollector._record_to_body`.
    """

    def open_channel(self, channel: str, min_level: int, event_ids: list[int]) -> None:
        raise NotImplementedError("backend nativo não implementado nesta fase")

    def read(self, limit: int = 100) -> Iterator[dict[str, Any]]:
        raise NotImplementedError("backend nativo não implementado nesta fase")


class WindowsEventCollector(Collector):
    name = "winevent"
    capabilities = ("os_eventlog",)

    def __init__(self, ctx: CollectorContext) -> None:
        super().__init__(ctx)
        self._channels: set[str] = set()
        self._min_level = 3
        self._event_ids: set[int] = set()
        self._tailer: FileTailer | None = None

    def on_configure(self) -> None:
        self._channels = {str(c) for c in (self.cfg_get("channels") or [])}
        self._min_level = int(self.cfg_get("min_level", 3))
        self._event_ids = {int(i) for i in (self.cfg_get("event_ids") or [])}
        self._poll_seconds = max(0.2, float(self.cfg_get("poll_seconds", 5.0)))
        sim_path = self.cfg_get("sim_path")
        self._tailer = (
            FileTailer(
                str(sim_path), self.ctx.state,
                read_from_end=bool(self.cfg_get("read_from_end", True)),
                max_line_bytes=int(self.cfg_get("max_line_bytes", 16384)),
                key=f"winevent:{sim_path}",
            )
            if sim_path
            else None
        )

    # ---------------------------------------------------------------- interno
    def _accept(self, record: dict[str, Any]) -> bool:
        channel = str(record.get("channel") or "").lower()
        if self._channels and channel not in self._channels:
            return False
        try:
            level = int(record.get("level", 4))
        except (TypeError, ValueError):
            level = 4
        if level > self._min_level:
            return False
        if self._event_ids:
            try:
                event_id = int(record.get("event_id", 0))
            except (TypeError, ValueError):
                return False
            if event_id not in self._event_ids:
                return False
        return True

    def _record_to_body(self, record: dict[str, Any]) -> dict[str, Any]:
        now = self.ctx.now()
        try:
            level = int(record.get("level", 4))
        except (TypeError, ValueError):
            level = 4
        try:
            event_id = int(record.get("event_id", 0))
        except (TypeError, ValueError):
            event_id = 0
        action = EVENT_ID_ACTIONS.get(event_id, "event_record")
        ts = now
        raw_ts = record.get("ts")
        if raw_ts:
            try:
                ts = float(raw_ts) if isinstance(raw_ts, (int, float)) else now
            except (TypeError, ValueError):
                ts = now
        message = str(record.get("message") or "")
        labels: dict[str, Any] = {
            "collector": "winevent",
            "channel": str(record.get("channel") or "unknown"),
            "event_id": str(event_id),
            "level": str(level),
        }
        if record.get("provider"):
            labels["provider"] = str(record["provider"])[:80]
        user = record.get("user")
        process = record.get("process") or {}
        return {
            "category": "os_eventlog",
            "module": "winevent",
            "action": action,
            "source": "os_eventlog",
            "severity": LEVEL_TO_SEVERITY.get(level, 4),
            "ts": ts,
            "host": {"name": str(record.get("host") or self.ctx.host_profile.get("name"))},
            "user": {"name": str(user)} if user else {},
            "process": dict(process) if isinstance(process, dict) else {},
            "raw": raw_field(message),
            "labels": labels,
        }

    # ----------------------------------------------------------------- coleta
    def collect(self) -> Iterator[dict[str, Any]]:
        if self._tailer is None:
            return
        result = self._tailer.read()
        for line in result.lines:
            try:
                record = json.loads(line)
            except json.JSONDecodeError:
                self.bump("malformed")
                continue
            if not isinstance(record, dict) or not self._accept(record):
                continue
            self.bump("lines")
            yield self._record_to_body(record)