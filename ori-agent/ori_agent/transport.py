"""Transporte único do ORI AGENT: mTLS, token por tenant/host, lote, heartbeat e backoff.

Somente saída (agente → servidor). O servidor nunca inicia conexão com o host.
"""

from __future__ import annotations

import http.client
import json
import random
import ssl
from typing import Any
from urllib.parse import quote, urlsplit

from .config import Config, ConfigError
from .version import AGENT_VERSION, PROTOCOL

INGEST_PATH = "/v1/ingest"
HEARTBEAT_PATH = "/v1/heartbeat"
POLICY_PATH = "/v1/policy"
UPDATE_MANIFEST_PATH = "/v1/update"

OK_STATUSES = (200, 201, 202)


class TransportError(Exception):
    """Falha de transporte: rede, TLS, DNS, timeout ou token ausente."""


def backoff_delay(attempt: int, base: float = 2.0, cap: float = 300.0) -> float:
    """Backoff exponencial com jitter completo. attempt >= 1."""
    attempt = max(1, int(attempt))
    ceiling = min(float(cap), float(base) * (2 ** (attempt - 1)))
    return round(random.uniform(ceiling * 0.5, ceiling), 3)


class Transport:
    """Cliente HTTP(S) com mTLS, token por tenant/host e cabeçalhos de correlação."""

    def __init__(self, config: Config, metrics: Any = None, audit: Any = None) -> None:
        self.config = config
        self.metrics = metrics
        self.audit = audit
        self._server = config.server
        parts = urlsplit(str(self._server.get("base_url") or ""))
        if parts.scheme not in ("http", "https") or not parts.hostname:
            raise TransportError(f"base_url inválida: {self._server.get('base_url')!r}")
        self.scheme = parts.scheme
        self.host = parts.hostname
        self.port = int(parts.port or (443 if parts.scheme == "https" else 80))
        self.base_path = (parts.path or "").rstrip("/")
        self._token_cache: str | None = None

    # --------------------------------------------------------------- segurança
    def _read_token(self) -> str:
        """Lê o token do disco a cada requisição para suportar rotação."""
        try:
            token = self.config.read_token()
        except ConfigError as exc:
            raise TransportError(str(exc)) from exc
        if not token:
            raise TransportError("token de tenant/host vazio")
        return token

    def _ssl_context(self) -> ssl.SSLContext:
        ca_file = self._server.get("ca_file") or None
        ctx = ssl.create_default_context(cafile=str(ca_file) if ca_file else None)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        cert, key = self._server.get("client_cert"), self._server.get("client_key")
        if cert and key:
            ctx.load_cert_chain(str(cert), str(key))
        if bool(self._server.get("verify", True)):
            ctx.check_hostname = True
            ctx.verify_mode = ssl.CERT_REQUIRED
        else:
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
        return ctx

    def _connect(self) -> http.client.HTTPConnection:
        timeout = float(self._server.get("timeout_seconds", 15))
        if self.scheme == "https":
            return http.client.HTTPSConnection(
                self.host, self.port, timeout=timeout, context=self._ssl_context()
            )
        return http.client.HTTPConnection(self.host, self.port, timeout=timeout)

    # ---------------------------------------------------------------- requisição
    def _request(
        self,
        method: str,
        path: str,
        body: bytes | None = None,
        headers: dict[str, str] | None = None,
    ) -> tuple[int, Any, bytes]:
        hdrs = {
            "User-Agent": f"ORI-AGENT/{AGENT_VERSION}",
            "X-ORI-Tenant": self.config.tenant_id,
            "X-ORI-Host": self.config.host_id,
            "X-ORI-Agent-Version": AGENT_VERSION,
            "X-ORI-Protocol": PROTOCOL,
            "Authorization": f"Bearer {self._read_token()}",
            "Accept": "application/json",
        }
        if headers:
            hdrs.update(headers)

        conn = self._connect()
        try:
            conn.request(method, self.base_path + path, body=body, headers=hdrs)
            resp = conn.getresponse()
            raw = resp.read()
            status = int(resp.status)
        except (OSError, http.client.HTTPException, ssl.SSLError) as exc:
            if self.metrics is not None:
                self.metrics.inc("http_errors_total")
            raise TransportError(f"{method} {path}: {exc}") from exc
        finally:
            try:
                conn.close()
            except Exception:
                pass

        payload: Any = None
        if raw:
            try:
                payload = json.loads(raw.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError):
                payload = None
        if self.metrics is not None:
            self.metrics.inc("http_requests_total")
        return status, payload, raw

    # ------------------------------------------------------------------ público
    def send_batch(self, body: bytes, batch_id: str, n_events: int) -> dict[str, Any]:
        """Envia um lote comprimido (gzip) em NDJSON para /v1/ingest."""
        status, payload, raw = self._request(
            "POST",
            INGEST_PATH,
            body=body,
            headers={
                "Content-Type": "application/x-ndjson",
                "Content-Encoding": "gzip",
                "X-ORI-Batch-Id": str(batch_id),
                "X-ORI-Event-Count": str(int(n_events)),
            },
        )
        result: dict[str, Any] = {
            "status": status,
            "payload": payload,
            "raw_bytes": len(raw),
            "accepted": 0,
        }
        if isinstance(payload, dict):
            try:
                result["accepted"] = int(payload.get("accepted") or 0)
            except (TypeError, ValueError):
                result["accepted"] = 0
        return result

    def heartbeat(self, payload: dict[str, Any]) -> dict[str, Any]:
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        status, response, _ = self._request(
            "POST", HEARTBEAT_PATH, body=body, headers={"Content-Type": "application/json"}
        )
        return {"status": status, "payload": response}

    def fetch_policy(self, host_id: str) -> dict[str, Any]:
        path = f"{POLICY_PATH}?host={quote(str(host_id))}"
        status, payload, _ = self._request("GET", path)
        return {"status": status, "payload": payload}

    def fetch_update_manifest(self, channel: str = "stable") -> dict[str, Any]:
        path = f"{UPDATE_MANIFEST_PATH}?channel={quote(str(channel))}"
        status, payload, _ = self._request("GET", path)
        return {"status": status, "payload": payload}

    def download(self, path: str) -> bytes:
        status, _, raw = self._request("GET", path)
        if status != 200:
            raise TransportError(f"download {path}: HTTP {status}")
        return raw