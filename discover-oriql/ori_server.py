
"""ORI SIEM — servidor de demonstracao do DISCOVER (ori_server.py).

Somente biblioteca padrao. Sobe em http://localhost:8080, serve discover.html
e a API /api/discover, /api/export.csv, /api/schema e /api/health.
"""
from __future__ import annotations

import json
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlparse

import ori_discover
import ori_schema
import oriql
import synth

BASE_DIR = Path(__file__).resolve().parent
EVENTS = synth.generate_events(count=20000, seed=7)
TENANTS = ("t-alpha", "t-beta")
TENANT_PADRAO = "t-alpha"


def _json(handler, status, payload):
    body = json.dumps(payload, ensure_ascii=False, default=str).encode("utf-8")
    handler.send_response(status)
    handler.send_header("Content-Type", "application/json; charset=utf-8")
    handler.send_header("Content-Length", str(len(body)))
    handler.end_headers()
    handler.wfile.write(body)


class Handler(BaseHTTPRequestHandler):
    server_version = "ORI-Discover/1.0"

    def log_message(self, *args):
        pass

    def do_GET(self):
        path = urlparse(self.path).path
        if path in ("/", "/index.html", "/discover"):
            html = (BASE_DIR / "discover.html").read_text(encoding="utf-8").encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(html)))
            self.end_headers()
            self.wfile.write(html)
            return
        if path == "/api/health":
            _json(self, 200, {"ok": True, "events": len(EVENTS), "tenant": TENANT_PADRAO})
            return
        if path == "/api/schema":
            _json(self, 200, {"fields": ori_schema.schema_as_list(),
                              "columns": ori_schema.DEFAULT_DISCOVER_COLUMNS})
            return
        _json(self, 404, {"error": {"code": "E_NOT_FOUND", "message": "rota inexistente"}})

    def do_POST(self):
        path = urlparse(self.path).path
        length = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(length) if length else b"{}"
        try:
            payload = json.loads(raw.decode("utf-8") or "{}")
        except ValueError:
            _json(self, 400, {"error": {"code": "E_BODY", "message": "JSON invalido no corpo"}})
            return

        tenant = payload.get("tenant_id") or TENANT_PADRAO
        if tenant not in TENANTS:
            _json(self, 403, {"error": {"code": "E_TENANT", "message": "tenant nao autorizado"}})
            return

        common = dict(
            query=payload.get("query") or "*",
            tenant_id=tenant,
            time_from=payload.get("time_from"),
            time_to=payload.get("time_to"),
            sort=payload.get("sort"),
            strict_fields=bool(payload.get("strict_fields", True)),
        )
        try:
            if path == "/api/export.csv":
                rows = ori_discover.collect(EVENTS, limit=50000, **common)
                cols = payload.get("columns") or ori_schema.DEFAULT_DISCOVER_COLUMNS
                data = ori_discover.export_csv(rows, cols).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "text/csv; charset=utf-8")
                self.send_header("Content-Disposition", 'attachment; filename="ori-discover.csv"')
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)
                return
            result = ori_discover.search(
                EVENTS,
                page=payload.get("page", 1),
                page_size=payload.get("page_size", 25),
                columns=payload.get("columns"),
                histogram_buckets=payload.get("histogram_buckets", 48),
                **common,
            )
        except oriql.OriQLError as exc:
            _json(self, 400, {"error": exc.to_dict()})
            return
        _json(self, 200, result)


def main():
    host = os.environ.get("ORI_HOST", "127.0.0.1")
    port = int(os.environ.get("ORI_PORT", "8080"))
    print("ORI SIEM Discover em http://%s:%d  (%d eventos sinteticos)" % (host, port, len(EVENTS)))
    ThreadingHTTPServer((host, port), Handler).serve_forever()


if __name__ == "__main__":
    main()
