# ori_feeds/httpc.py
"""Cliente HTTP mínimo (stdlib) com coleta condicional, compressão e retry."""
from __future__ import annotations

import gzip
import time
import urllib.error
import urllib.parse
import urllib.request
import zlib
from dataclasses import dataclass

MB = 1024 * 1024
ALLOWED_SCHEMES = ("http", "https")
RETRY_STATUS = (429, 500, 502, 503, 504)


class FetchError(RuntimeError):
    """Falha de rede/HTTP tratável pelo orquestrador."""


class ResponseTooLarge(FetchError):
    """Resposta excede o limite de download configurado."""


class BlockedURL(FetchError):
    """URL fora de http/https (proteção contra file:// e afins)."""


@dataclass
class FetchResult:
    status: int = 0
    body: bytes = b""
    etag: str | None = None
    last_modified: str | None = None
    url: str = ""
    encoding: str = ""
    bytes_received: int = 0
    compressed: bool = False
    fetched_at: int = 0
    not_modified: bool = False

    @property
    def ok(self) -> bool:
        return self.status == 200 and not self.not_modified


class _SafeRedirect(urllib.request.HTTPRedirectHandler):
    max_redirections = 5

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if urllib.parse.urlsplit(newurl).scheme not in ALLOWED_SCHEMES:
            raise BlockedURL(f"redirecionamento bloqueado: {newurl}")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def decompress(body: bytes, encoding: str) -> tuple[bytes, bool]:
    """Descomprime gzip/deflate (transporte). Retorna (bytes, comprimido)."""
    enc = (encoding or "").lower().strip()
    if not body or enc not in ("gzip", "x-gzip", "deflate"):
        return body, False
    try:
        if enc == "deflate":
            try:
                return zlib.decompress(body), True
            except zlib.error:
                return zlib.decompress(body, -zlib.MAX_WBITS), True
        return gzip.decompress(body), True
    except (OSError, zlib.error) as exc:
        raise FetchError(f"falha ao descomprimir ({enc}): {exc}") from exc


class HttpClient:
    """GET condicional com ETag/If-Modified-Since, retry e limite de tamanho."""

    def __init__(self, timeout: float = 30.0, retries: int = 2, backoff: float = 0.8,
                 user_agent: str = "ORI-SIEM/1.0 (ORI FEEDS)", sleep=time.sleep):
        self.timeout = float(timeout)
        self.retries = max(0, int(retries))
        self.backoff = float(backoff)
        self.user_agent = user_agent
        self._sleep = sleep
        self._opener = urllib.request.build_opener(_SafeRedirect())

    # -- API pública -----------------------------------------------------
    def get(self, url: str, headers: dict | None = None, etag: str | None = None,
            last_modified: str | None = None, max_bytes: int = 64 * MB) -> FetchResult:
        self._validate(url)
        hdrs = {"User-Agent": self.user_agent, "Accept-Encoding": "gzip, deflate"}
        if headers:
            hdrs.update({k: v for k, v in headers.items() if v})
        if etag:
            hdrs["If-None-Match"] = etag
        if last_modified:
            hdrs["If-Modified-Since"] = last_modified

        last_exc: Exception | None = None
        for attempt in range(self.retries + 1):
            try:
                return self._once(url, hdrs, max_bytes)
            except ResponseTooLarge:
                raise
            except urllib.error.HTTPError as exc:
                if exc.code == 304:
                    return FetchResult(status=304, not_modified=True, url=url,
                                       etag=etag, last_modified=last_modified,
                                       fetched_at=int(time.time()))
                last_exc = FetchError(f"HTTP {exc.code} em {url}")
                if exc.code not in RETRY_STATUS or attempt >= self.retries:
                    raise last_exc from exc
                self._sleep(self._delay(attempt, exc.headers.get("Retry-After")))
            except (urllib.error.URLError, TimeoutError, OSError) as exc:
                last_exc = FetchError(f"rede: {exc}")
                if attempt >= self.retries:
                    raise last_exc from exc
                self._sleep(self._delay(attempt))
        raise last_exc or FetchError(f"falha ao buscar {url}")

    # -- internos --------------------------------------------------------
    @staticmethod
    def _validate(url: str) -> None:
        parts = urllib.parse.urlsplit(url)
        if parts.scheme not in ALLOWED_SCHEMES or not parts.netloc:
            raise BlockedURL(f"URL inválida ou bloqueada: {url}")

    def _delay(self, attempt: int, retry_after: str | None = None) -> float:
        if retry_after:
            try:
                return min(10.0, max(0.0, float(retry_after)))
            except ValueError:
                pass
        return self.backoff * (2 ** attempt)

    def _once(self, url: str, hdrs: dict, max_bytes: int) -> FetchResult:
        req = urllib.request.Request(url, headers=hdrs, method="GET")
        with self._opener.open(req, timeout=self.timeout) as resp:
            raw = resp.read(max_bytes + 1)
            if len(raw) > max_bytes:
                raise ResponseTooLarge(f"resposta maior que {max_bytes} bytes: {url}")
            encoding = resp.headers.get("Content-Encoding", "")
            body, was_compressed = decompress(raw, encoding)
            return FetchResult(
                status=getattr(resp, "status", 200),
                body=body,
                etag=resp.headers.get("ETag"),
                last_modified=resp.headers.get("Last-Modified"),
                url=resp.geturl(),
                encoding=encoding,
                bytes_received=len(raw),
                compressed=was_compressed,
                fetched_at=int(time.time()),
            )