"""Payloads OTLP/JSON (métricas e traces) e exportador HTTP opcional."""
from __future__ import annotations

import json
import time
import urllib.error
import urllib.request
from typing import Any, Dict, List, Optional

from ..models import Span
from ..registry import MetricsRegistry

SCOPE_NAME = "ori.siem.observability"
SCOPE_VERSION = "1.0.0"
AGGREGATION_TEMPORALITY_CUMULATIVE = 2
SPAN_KIND_INTERNAL = 1
STATUS_CODE_OK = 1
STATUS_CODE_ERROR = 2


def _attribute(key: str, value: Any) -> Dict[str, Any]:
    if isinstance(value, bool):
        return {"key": key, "value": {"boolValue": value}}
    if isinstance(value, int):
        return {"key": key, "value": {"intValue": str(value)}}
    if isinstance(value, float):
        return {"key": key, "value": {"doubleValue": value}}
    return {"key": key, "value": {"stringValue": str(value)}}


def _attributes(labels: Dict[str, Any]) -> List[Dict[str, Any]]:
    return [_attribute(str(k), v) for k, v in sorted((labels or {}).items())]


def _resource(service_name: str, service_version: str, environment: str) -> Dict[str, Any]:
    return {"attributes": [
        _attribute("service.name", service_name),
        _attribute("service.version", service_version),
        _attribute("deployment.environment", environment),
    ]}


def build_metrics_payload(registry: MetricsRegistry, service_name: str = "ori-siem",
                          service_version: str = "1.0.0", environment: str = "dev",
                          now_ns: Optional[int] = None,
                          start_ns: Optional[int] = None) -> Dict[str, Any]:
    now = int(now_ns if now_ns is not None else time.time() * 1e9)
    start = int(start_ns if start_ns is not None else now)
    metrics: List[Dict[str, Any]] = []
    for family in registry.families_snapshot():
        metric_type = family["type"]
        for series in family["series"]:
            labels = _attributes(series["labels"])
            if metric_type == "histogram":
                bounds = list(family.get("bounds") or [])
                cumulative = list(series.get("counts") or [])
                non_cumulative: List[str] = []
                previous = 0
                for value in cumulative:
                    non_cumulative.append(str(max(0, int(value) - previous)))
                    previous = int(value)
                non_cumulative.append(str(max(0, int(series["count"]) - previous)))
                metrics.append({
                    "name": family["name"], "unit": family.get("unit", "") or "ms",
                    "description": family.get("help", ""),
                    "histogram": {
                        "aggregationTemporality": AGGREGATION_TEMPORALITY_CUMULATIVE,
                        "dataPoints": [{
                            "attributes": labels, "startTimeUnixNano": str(start),
                            "timeUnixNano": str(now), "count": str(int(series["count"])),
                            "sum": float(series["sum"]),
                            "bucketCounts": non_cumulative,
                            "explicitBounds": [float(b) for b in bounds],
                        }],
                    },
                })
            elif metric_type == "counter":
                metrics.append({
                    "name": family["name"], "unit": family.get("unit", ""),
                    "description": family.get("help", ""),
                    "sum": {
                        "aggregationTemporality": AGGREGATION_TEMPORALITY_CUMULATIVE,
                        "isMonotonic": True,
                        "dataPoints": [{
                            "attributes": labels, "startTimeUnixNano": str(start),
                            "timeUnixNano": str(now), "asDouble": float(series["value"]),
                        }],
                    },
                })
            else:
                metrics.append({
                    "name": family["name"], "unit": family.get("unit", ""),
                    "description": family.get("help", ""),
                    "gauge": {"dataPoints": [{
                        "attributes": labels, "timeUnixNano": str(now),
                        "asDouble": float(series["value"]),
                    }]},
                })
    return {
        "resourceMetrics": [{
            "resource": _resource(service_name, service_version, environment),
            "scopeMetrics": [{
                "scope": {"name": SCOPE_NAME, "version": SCOPE_VERSION},
                "metrics": metrics,
            }],
        }]
    }


def build_traces_payload(spans: List[Span], service_name: str = "ori-siem",
                         service_version: str = "1.0.0", environment: str = "dev") -> Dict[str, Any]:
    items: List[Dict[str, Any]] = []
    for span in spans:
        attributes = {"ori.stage": span.stage}
        if span.source:
            attributes["ori.source"] = span.source
        if span.event_id:
            attributes["ori.event_id"] = span.event_id
        attributes.update(span.attributes or {})
        start_ns = int(span.started_at * 1e9)
        end_ns = int((span.started_at + span.duration_ms / 1000.0) * 1e9)
        item: Dict[str, Any] = {
            "traceId": span.trace_id, "spanId": span.span_id, "name": span.name,
            "kind": SPAN_KIND_INTERNAL, "startTimeUnixNano": str(start_ns),
            "endTimeUnixNano": str(end_ns),
            "attributes": _attributes(attributes),
            "status": {"code": STATUS_CODE_OK if span.status == "ok" else STATUS_CODE_ERROR},
        }
        if span.parent_span_id:
            item["parentSpanId"] = span.parent_span_id
        items.append(item)
    return {
        "resourceSpans": [{
            "resource": _resource(service_name, service_version, environment),
            "scopeSpans": [{
                "scope": {"name": SCOPE_NAME, "version": SCOPE_VERSION},
                "spans": items,
            }],
        }]
    }


class OtlpHttpExporter:
    """Exportador OTLP/HTTP opcional. Desabilitado por padrão: nenhuma rede sem opt-in."""

    def __init__(self, endpoint: str = "", timeout_seconds: float = 5.0,
                 headers: Optional[Dict[str, str]] = None, enabled: bool = False) -> None:
        self.endpoint = (endpoint or "").rstrip("/")
        self.timeout_seconds = float(timeout_seconds)
        self.headers = dict(headers or {})
        self.enabled = bool(enabled and self.endpoint)

    def _post(self, path: str, payload: Dict[str, Any]) -> Dict[str, Any]:
        if not self.enabled:
            return {"status": "disabled", "reason": "exportador OTLP desabilitado"}
        url = self.endpoint + path
        body = json.dumps(payload).encode("utf-8")
        request = urllib.request.Request(url, data=body, method="POST",
                                         headers={"Content-Type": "application/json", **self.headers})
        try:
            with urllib.request.urlopen(request, timeout=self.timeout_seconds) as response:
                return {"status": "ok", "http_status": response.status}
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            return {"status": "error", "detail": f"{type(exc).__name__}: {exc}"}

    def export_metrics(self, registry: MetricsRegistry, **kwargs: Any) -> Dict[str, Any]:
        return self._post("/v1/metrics", build_metrics_payload(registry, **kwargs))

    def export_traces(self, spans: List[Span], **kwargs: Any) -> Dict[str, Any]:
        return self._post("/v1/traces", build_traces_payload(spans, **kwargs))