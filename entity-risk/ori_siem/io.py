"""ORI SIEM — carregamento dos dados sintéticos do pacote (JSON local)."""
from __future__ import annotations

import json
from pathlib import Path

from .models import AnalystNote, ContextEvent, Entity, Signal


def read_json(path, default=None):
    path = Path(path)
    if not path.exists():
        if default is not None:
            return default
        raise FileNotFoundError(f"arquivo de dados ausente: {path.name}")
    with path.open("r", encoding="utf-8") as fh:
        return json.load(fh)


def load_entities(data_dir) -> dict[str, Entity]:
    items = read_json(Path(data_dir) / "entities.json", default=[])
    return {entity.key: entity for entity in (Entity.from_dict(i) for i in items)}


def load_signals(data_dir) -> list[Signal]:
    return [Signal.from_dict(i) for i in read_json(Path(data_dir) / "signals.json", default=[])]


def load_events(data_dir) -> list[ContextEvent]:
    return [ContextEvent.from_dict(i) for i in read_json(Path(data_dir) / "events.json", default=[])]


def load_notes(data_dir) -> list[AnalystNote]:
    return [AnalystNote.from_dict(i) for i in read_json(Path(data_dir) / "notes.json", default=[])]


def load_relations(data_dir) -> dict[str, list[tuple[str, float]]]:
    raw = read_json(Path(data_dir) / "relations.json", default={})
    return {key: [(str(peer), float(factor)) for peer, factor in value] for key, value in raw.items()}