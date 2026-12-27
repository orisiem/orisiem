"""Endpoints HTTP do módulo (stdlib): /metrics, /healthz e /api/observability/*."""
from __future__ import annotations

import json
import mimetypes
import os
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Dict, Tuple
from urllib.parse import parse_qs, urlparse

from .api import ObservabilityHub


def _json(payload: Any, status: int = 200) -> Tuple[int, str, str]:
    return status, "application/json; charset=utf-8", json.dumps(payload, ensure_ascii=False, default=str)


def _route(hub: ObservabilityHub, path: str, query: Dict[str, list]) -> Tuple[int, str, str]:
    if path == "/metrics":
        return 200, "text/plain; version=0.0.4; charset=utf-8", hub.prometheus_text()
    if path in ("/healthz", "/api/observability/health"):
        return _json(hub.healthz())
    if path == "/api/observability/summary":
        return _json(hub.evaluate())
    if path == "/api/observability/slos":
        return _json(hub.slo_report())
    if path == "/api/observability/alerts":
        return _json({"active": hub.active_alerts(), "events": hub.alert_events(50)})
    if path == "/api/observability/traces":
        limit = int((query.get("limit") or ["25"])[0])
        return _json({"traces": hub.traces(limit)})
    if path.startswith("/api/observability/traces/"):
        trace_id = path.rsplit("/", 1)[-1]
        item = hub.trace_store.get(trace_id)
        if item is None:
            return _json({"error": "trace não encontrado", "trace_id": trace_id}, 404)
        return _json(item)
    if path.startswith("/console/") and hub.config.console_dir:
        relative = path[len("/console/"):].replace("/", os.sep)
        candidate = os.path.normpath(os.path.join(hub.config.console_dir, relative))
        base = os.path.normpath(hub.config.console_dir)
        if candidate.startswith(base) and os.path.isfile(candidate):
            content_type = mimetypes.guess_type(candidate)[0] or "application/octet-stream"
            with open(candidate, "r", encoding="utf-8") as handle:
                return 200, content_type + "; charset=utf-8", handle.read()
        return _json({"error": "arquivo não encontrado"}, 404)
    return _json({"error": "rota não encontrada", "path": path}, 404)


def make_handler(hub: ObservabilityHub):
    class Handler(BaseHTTPRequestHandler):
        server_version = "OriObservability/1.0"

        def do_GET(self) -> None:  # noqa: N802
            parsed = urlparse(self.path)
            path = parsed.path.rstrip("/") or "/"
            try:
                status, content_type, body = _route(hub, path, parse_qs(parsed.query))
            except Exception as exc:  # nunca expõe stack trace
                status, content_type, body = _json(
                    {"error": "falha interna", "detail": type(exc).__name__}, 500)
            data = body.encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.end_headers()
            self.wfile.write(data)

        def log_message(self, fmt: str, *args: Any) -> None:  # silencioso
            return

    return Handler


class ObservabilityServer:
    def __init__(self, hub: ObservabilityHub, host: str = "127.0.0.1", port: int = 9464) -> None:
        self._httpd = ThreadingHTTPServer((host, port), make_handler(hub))
        self.host = self._httpd.server_address[0]
        self.port = self._httpd.server_address[1]
        self._thread: Any = None

    @property
    def url(self) -> str:
        return f"http://{self.host}:{self.port}"

    def start(self) -> "ObservabilityServer":
        self._thread = threading.Thread(target=self._httpd.serve_forever,
                                        name="ori-obs-http", daemon=True)
        self._thread.start()
        return self

    def stop(self, timeout: float = 2.0) -> None:
        self._httpd.shutdown()
        self._httpd.server_close()