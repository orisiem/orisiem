"""ORI SIEM — enriquecimento offline de entidades (implementação original).

Conceito público de referência: enriquecimento por inventário, diretório de
identidades e inteligência de indicadores (entity store/lookups em SIEMs de mercado,
modelo de dados unificado + integrações em XDRs de mercado). Implementação própria: provedores locais, cache com
TTL, proveniência e confiança por registro. Nenhuma chamada de rede é feita aqui.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Optional

from .models import EntityRef, iso, parse_ts


@dataclass(frozen=True)
class EnrichmentRecord:
    entity_key: str
    provider: str
    fields: dict[str, Any]
    confidence: float
    source: str
    generated_at: datetime
    ttl_minutes: int

    def is_stale(self, now) -> bool:
        now_dt = parse_ts(now)
        return (now_dt - self.generated_at).total_seconds() > self.ttl_minutes * 60

    def to_dict(self) -> dict:
        return {
            "entity_key": self.entity_key, "provider": self.provider, "fields": dict(self.fields),
            "confidence": self.confidence, "source": self.source,
            "generated_at": iso(self.generated_at), "ttl_minutes": self.ttl_minutes,
        }


class Enricher:
    name = "base"
    entity_types: tuple[str, ...] = ()
    confidence = 0.80
    source_label = "tabela local sintética"
    ttl_minutes = 1440

    def __init__(self, data: Optional[dict[str, dict]] = None, ttl_minutes: Optional[int] = None):
        self._data = data or {}
        if ttl_minutes is not None:
            self.ttl_minutes = ttl_minutes
        self._cache: dict[str, EnrichmentRecord] = {}
        self.stats = {"lookups": 0, "cache_hits": 0, "misses": 0, "stale": 0}

    def supports(self, ref: EntityRef) -> bool:
        return ref.entity_type in self.entity_types

    def _lookup(self, ref: EntityRef) -> Optional[dict]:
        return self._data.get(ref.entity_id)

    def enrich(self, ref: EntityRef, now=None) -> Optional[EnrichmentRecord]:
        now_dt = parse_ts(now) if now is not None else datetime.now(timezone.utc)
        if not self.supports(ref):
            return None
        self.stats["lookups"] += 1
        cached = self._cache.get(ref.key)
        if cached is not None and not cached.is_stale(now_dt):
            self.stats["cache_hits"] += 1
            return cached
        if cached is not None:
            self.stats["stale"] += 1
        fields = self._lookup(ref)
        if fields is None:
            self.stats["misses"] += 1
            return None
        record = EnrichmentRecord(
            entity_key=ref.key, provider=self.name, fields=dict(fields),
            confidence=self.confidence, source=self.source_label,
            generated_at=now_dt, ttl_minutes=self.ttl_minutes,
        )
        self._cache[ref.key] = record
        return record


class AssetEnricher(Enricher):
    name = "ativo"
    entity_types = ("host", "cloud_resource")
    confidence = 0.85
    source_label = "inventário de ativos sintético"


class IdentityEnricher(Enricher):
    name = "identidade"
    entity_types = ("user", "email")
    confidence = 0.80
    source_label = "diretório de identidades sintético"


class IpIntelEnricher(Enricher):
    name = "ip"
    entity_types = ("ip",)
    confidence = 0.70
    source_label = "inteligência de IP sintética"


class HashIntelEnricher(Enricher):
    name = "hash"
    entity_types = ("hash",)
    confidence = 0.60
    source_label = "inteligência de hash sintética"


class GeoEnricher(Enricher):
    name = "geo"
    entity_types = ("ip",)
    confidence = 0.50
    source_label = "tabela geográfica offline sintética"


class EnrichmentPipeline:
    """Executa provedores em ordem, mescla campos e registra proveniência."""

    def __init__(self, enrichers: list[Enricher]):
        self.enrichers = list(enrichers)

    def enrich(self, ref: EntityRef, now=None) -> Optional[EnrichmentRecord]:
        fields: dict[str, Any] = {}
        provenance: list[dict] = []
        confidences: list[float] = []
        ttls: list[int] = []
        providers: list[str] = []
        for enricher in self.enrichers:
            record = enricher.enrich(ref, now)
            if record is None:
                continue
            providers.append(record.provider)
            confidences.append(record.confidence)
            ttls.append(record.ttl_minutes)
            provenance.append({"provider": record.provider, "source": record.source,
                               "confidence": record.confidence})
            fields.update(record.fields)
        if not fields:
            return None
        return EnrichmentRecord(
            entity_key=ref.key, provider="+".join(providers), fields=fields,
            confidence=min(confidences), source="pipeline local",
            generated_at=parse_ts(now) if now is not None else datetime.now(timezone.utc),
            ttl_minutes=min(ttls),
        )