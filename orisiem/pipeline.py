"""Pipeline: parse -> normalize -> detect -> enrich -> score -> persist -> case.

Cada registro bruto passa por: parse_record, normalize, criacao do Event,
avaliacao do Engine, enriquecimento por CTI, scoring de risco,
deduplicacao e, quando o score passa de ``auto_case_score``, abertura de caso.
"""
from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, replace
from typing import Any, Iterable, Mapping

from .dedup import dedup_key
from .detect.engine import Engine
from .errors import ParseError
from .indicators import IndicatorStore
from .ingest import parse_record
from .models import Alert, Event, utcnow
from .normalize import normalize
from .risk import SEVERITY_STRENGTH, band, incident_score
from .store import Store


def _raw_ref(text: str) -> str:
    """Hash curto do registro bruto, guardado no Event para rastreabilidade."""
    return hashlib.sha256(text.encode()).hexdigest()[:16]


def _number(value: Any, default: float) -> float:
    """Converte para float com fallback (campo ausente ou nao numerico)."""
    try:
        return float(value)
    except (TypeError, ValueError):
        return default


def _scope(event: Event) -> float:
    """Componente de escopo/impacto: 80 quando severity_id >= 4, senao 60."""
    return 80.0 if int(_number(event.get("severity_id"), 0)) >= 4 else 60.0


def _corroboration(event: Event) -> float:
    """Componente de corroboracao: 70 com usuario+origem ou origem+destino, senao 50."""
    user = event.get("user.name")
    src = event.get("source.ip")
    dst = event.get("destination.ip")
    return 70.0 if (user and src) or (src and dst) else 50.0


def _entity(alert: Alert, event: Event) -> str:
    """Entidade usada na deduplicacao: grupo do alerta ou identidade do evento."""
    if alert.group:
        return "|".join(f"{k}={v}" for k, v in sorted(alert.group.items()))
    return str(event.get("user.name") or event.get("host.name")
               or event.get("source.ip") or "unknown")


@dataclass(slots=True)
class Pipeline:
    """Fluxo completo de ingestao a caso."""

    engine: Engine
    store: Store
    indicators: IndicatorStore | None = None
    auto_case_score: int = 70

    def ingest(self, tenant_id: str, records: Iterable[str | Mapping[str, Any]]) -> dict[str, Any]:
        """Processa registros do tenant e devolve o resumo do lote.

        Retorno: received, parsed, quarantined, alerts e cases.
        """
        received = parsed = 0
        quarantined: list[dict[str, Any]] = []
        new_alerts: list[Alert] = []
        cases: list[dict[str, Any]] = []

        for raw in records:
            received += 1
            text = raw if isinstance(raw, str) else json.dumps(raw, ensure_ascii=False, default=str)
            try:
                record = parse_record(text)
            except ParseError as exc:
                quarantined.append({"error": str(exc), "sample": text[:120]})
                continue
            fields = normalize(record.fields)
            event = Event(fields=fields, timestamp=record.timestamp or utcnow(),
                          source=record.fmt, tenant_id=tenant_id, raw_ref=_raw_ref(text))
            parsed += 1
            self.store.add_event(event)

            for alert in self.engine.process(event):
                cti = 100.0 if (self.indicators and self.indicators.enrich(event)) else 0.0
                score = incident_score(
                    SEVERITY_STRENGTH.get(alert.severity, 65),
                    _number(event.get("asset.criticality"), 60),
                    _scope(event), _corroboration(event), cti,
                )
                alert = replace(alert, score=score, band=band(score),
                                dedup_key=dedup_key(tenant_id, alert.rule_id,
                                                    _entity(alert, event), event.timestamp))
                if not self.store.add_alert(alert):
                    continue
                new_alerts.append(alert)
                if alert.score >= self.auto_case_score:
                    case = self.store.create_case(
                        tenant_id, f"[{alert.severity.upper()}] {alert.title}",
                        alert.severity, [alert.id])
                    cases.append(case)

        return {
            "received": received,
            "parsed": parsed,
            "quarantined": quarantined,
            "alerts": [a.to_dict() for a in new_alerts],
            "cases": cases,
        }
