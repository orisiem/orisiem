"""Indicadores de comprometimento (CTI) com TLP e validade."""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Iterable

from .models import Event

#: campos do evento consultados, por tipo de indicador
_FIELDS_BY_KIND = {
    "ip": ("source.ip", "destination.ip"),
    "domain": ("destination.domain", "url.domain"),
    "url": ("url.full",),
    "hash": ("file.hash.sha256", "file.hash.md5"),
}


@dataclass(frozen=True, slots=True)
class Indicator:
    """Indicador: valor, tipo, origem, confianca e TLP."""

    value: str
    kind: str
    source: str
    confidence: int = 50
    tlp: str = "CLEAR"
    valid_until: datetime | None = None

    def expired(self, now: datetime | None = None) -> bool:
        """True se a validade do indicador ja passou."""
        now = now or datetime.now(timezone.utc)
        return self.valid_until is not None and self.valid_until < now


class IndicatorStore:
    """Indice em memoria de indicadores ativos."""

    def __init__(self) -> None:
        self._items: dict[tuple[str, str], Indicator] = {}

    def add(self, indicator: Indicator) -> None:
        """Adiciona o indicador se ainda estiver valido."""
        if indicator.expired():
            return
        self._items[(indicator.kind, indicator.value.lower())] = indicator

    def extend(self, indicators: Iterable[Indicator]) -> None:
        """Adiciona varios indicadores."""
        for indicator in indicators:
            self.add(indicator)

    def purge(self) -> int:
        """Remove indicadores expirados; devolve a quantidade removida."""
        now = datetime.now(timezone.utc)
        stale = [k for k, v in self._items.items() if v.expired(now)]
        for key in stale:
            del self._items[key]
        return len(stale)

    def enrich(self, event: Event) -> list[Indicator]:
        """Devolve os indicadores que casam com o evento."""
        found: list[Indicator] = []
        for kind, fields in _FIELDS_BY_KIND.items():
            for field in fields:
                value = event.get(field)
                if value is None:
                    continue
                indicator = self._items.get((kind, str(value).lower()))
                if indicator:
                    found.append(indicator)
        return found

    def __len__(self) -> int:
        return len(self._items)
