"""Ajudas de teste: servidor falso de ingestão, configuração e políticas assinadas."""

from __future__ import annotations

import json
import threading
import time
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Iterator

from ori_agent.config import Config
from ori_agent.crypto import sign_object

KEY = bytes.fromhex("11" * 31 + "22")
KEY_ID = "k1"


def iso(ts: float) -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(ts))


def make_policy(
    *,
    key: bytes = KEY,
    key_id: str = KEY_ID,
    version: int = 1,
    scope_type: str = "host",
    scope_id: str = "host_test",
    tenant_id: str = "tnt_test",
    body: dict[str, Any] | None = None,
    issued_delta: float = -60,
    expires_delta: float = 86400,
    sign: bool = True,
) -> dict[str, Any]:
    """Monta uma política assinada com HMAC-SHA256, válida por padrão."""
    now = time.time()
    doc: dict[str, Any] = {
        "version": int(version),
        "tenant_id": tenant_id,
        "scope": {"type": scope_type, "id": scope_id},
        "issued_at": iso(now + issued_delta),
        "expires_at": iso(now + expires_delta),
        "body": body if body is not None else {},
    }
    if sign:
        doc["signature"] = {
            "alg": "HMAC-SHA256",
            "key_id": key_id,
            "value": sign_object(key, doc),
        }
    return doc


class FakeIngestServer:
    """Servidor HTTP local que imita /v1/ingest, /v1/heartbeat, /v1/policy, /v1/update."""

    def __init__(self) -> None:
        self.batches: list[dict[str, Any]] = []
        self.heartbeats: list[dict[str, Any]] = []
        self.policy_docs: list[dict[str, Any]] = []
        self.update_manifest: dict[str, Any] | None = None
        self.update_blob: bytes = b""
        self.status: int = 202
        self.heartbeat_response: dict[str, Any] = {
            "policy_version": 0,
            "update_available": False,
        }
        self._lock = threading.Lock()
        outer = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *args: Any) -> None:  # silencia log de teste
                pass

            def _reply(self, status: int, payload: Any) -> None:
                data = json.dumps(payload).encode("utf-8") if payload is not None else b""
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def do_POST(self) -> None:
                length = int(self.headers.get("Content-Length") or 0)
                body = self.rfile.read(length) if length else b""
                path = self.path.split("?")[0]
                if path.endswith("/v1/ingest"):
                    with outer._lock:
                        outer.batches.append({"headers": dict(self.headers), "body": body})
                    try:
                        accepted = int(self.headers.get("X-ORI-Event-Count") or 0)
                    except (TypeError, ValueError):
                        accepted = 0
                    self._reply(outer.status, {"accepted": accepted, "batch_id": "fake"})
                elif path.endswith("/v1/heartbeat"):
                    try:
                        payload = json.loads(body.decode("utf-8") or "{}")
                    except json.JSONDecodeError:
                        payload = {}
                    with outer._lock:
                        outer.heartbeats.append(payload)
                    self._reply(200, dict(outer.heartbeat_response))
                else:
                    self._reply(404, {"error": "not found"})

            def do_GET(self) -> None:
                path = self.path.split("?")[0]
                if path.endswith("/v1/policy"):
                    self._reply(200, {"policies": list(outer.policy_docs)})
                elif path.endswith("/v1/update"):
                    self._reply(200, {"manifest": outer.update_manifest})
                elif path.endswith("/download/update.tar.gz"):
                    data = outer.update_blob
                    self.send_response(200)
                    self.send_header("Content-Type", "application/octet-stream")
                    self.send_header("Content-Length", str(len(data)))
                    self.end_headers()
                    self.wfile.write(data)
                else:
                    self._reply(404, {"error": "not found"})

        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.port = int(self.httpd.server_address[1])
        self._thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)

    def start(self) -> "FakeIngestServer":
        self._thread.start()
        return self

    def stop(self) -> None:
        self.httpd.shutdown()
        self.httpd.server_close()
        self._thread.join(timeout=3)

    def record_headers(self, index: int = 0) -> dict[str, str]:
        with self._lock:
            raw = self.batches[index]["headers"]
        return {str(k).lower(): str(v) for k, v in raw.items()}


@contextmanager
def fake_server() -> Iterator[FakeIngestServer]:
    server = FakeIngestServer()
    server.start()
    try:
        yield server
    finally:
        server.stop()


def make_config(
    tmp_path: Path,
    *,
    port: int | None = None,
    base_url: str | None = None,
    token: str = "token-abc",
    extra: dict[str, Any] | None = None,
) -> Config:
    """Configuração local completa apontando para um servidor falso ou para um URL dado."""
    data_dir = Path(tmp_path) / "data"
    data_dir.mkdir(parents=True, exist_ok=True)
    (data_dir / "token").write_text(token, encoding="utf-8")
    url = base_url or f"http://127.0.0.1:{port}"
    raw: dict[str, Any] = {
        "tenant_id": "tnt_test",
        "host_id": "host_test",
        "data_dir": str(data_dir),
        "server": {"base_url": url, "timeout_seconds": 5},
        "policy_keys": {KEY_ID: KEY.hex()},
        "heartbeat_seconds": 3600,
        "policy_poll_seconds": 3600,
        "log_level": "error",
    }
    if extra:
        raw.update(extra)
    path = Path(tmp_path) / "config.json"
    path.write_text(json.dumps(raw), encoding="utf-8")
    return Config.load(path)