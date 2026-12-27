"""Backends de armazenamento de eventos.

O nucleo guarda eventos em memoria (janela por tenant). Para retencao
maior, um backend externo implementa o protocolo :class:`EventBackend` e
e :class:`BackedStore` delega a ele apenas a parte de eventos — casos,
alertas e auditoria continuam no Store (SQLite + memoria).

Dois backends prontos, ambos via HTTP usando so a biblioteca padrao:

- :class:`OpenSearchBackend` — busca full-text e agregacao;
- :class:`ClickHouseBackend` — colunar, alto volume, correlacao historica.

Por padrao exigem HTTPS publico; para cluster local, ``allow_private=True``.
"""
from __future__ import annotations

import json
import os
import re
import urllib.request
from typing import Any, Callable, Protocol, runtime_checkable
from urllib.parse import quote

from .errors import ConnectorError
from .models import Event
from .net import NoRedirect, check_public_https
from .store import Store


@runtime_checkable
class EventBackend(Protocol):
    """Protocolo de backend de eventos (duck typing)."""

    def add_event(self, event: Event) -> None:  # pragma: no cover - protocolo
        """Persiste um evento."""
        ...

    def events(self, tenant_id: str, limit: int = 100) -> list[dict[str, Any]]:  # pragma: no cover
        """Lista os eventos recentes do tenant, mais novos primeiro."""
        ...


Transport = Callable[[str, bytes, dict[str, str], float], bytes]


def _default_transport(url: str, body: bytes, headers: dict[str, str], timeout: float) -> bytes:
    """POST HTTPS usando urllib, sem seguir redirecionamento."""
    request = urllib.request.Request(url, data=body, headers=headers, method="POST")
    opener = urllib.request.build_opener(NoRedirect)
    with opener.open(request, timeout=timeout) as resp:  # noqa: S310
        return resp.read()


def _validate_url(url: str, allow_private: bool, resolve_dns: bool) -> None:
    """Valida esquema/host conforme o modo (publico por padrao)."""
    if allow_private:
        if not str(url).startswith(("https://", "http://")):
            raise ConnectorError("URL do backend precisa comecar com http(s)://")
    else:
        check_public_https(str(url), resolve=resolve_dns)


class OpenSearchBackend:
    """Backend de eventos em OpenSearch via REST (JSON sobre HTTP).

    Cada evento vai como documento JSON para o indice
    ``{index_prefix}-{tenant}`` e as consultas usam ``_search`` ordenado
    por ``@timestamp`` desc. O tenant do indice e sanitizado (so
    minusculas, digitos, hifen e sublinhado).
    """

    def __init__(self, url: str, index_prefix: str = "ori-events",
                 timeout: float = 10.0, allow_private: bool = False,
                 transport: Transport | None = None,
                 resolve_dns: bool = True) -> None:
        """Valida a URL e configura o transporte.

        Por padrao exige HTTPS publico e resolve o DNS (`resolve_dns=True`).
        `allow_private=True` aceita http:// e host interno (cluster local);
        `resolve_dns=False` pula a resolucao (testes offline).
        """
        _validate_url(str(url), allow_private, resolve_dns)
        self.url = str(url).rstrip("/")
        self.index_prefix = index_prefix
        self.timeout = float(timeout)
        self._transport: Transport = transport or _default_transport

    def _index(self, tenant_id: str) -> str:
        """Nome do indice do tenant, sanitizado."""
        safe = re.sub(r"[^a-z0-9_\-]", "_", str(tenant_id).lower()) or "default"
        return f"{self.index_prefix}-{safe}"

    def _call(self, url: str, body: bytes) -> bytes:
        """Executa o POST e traduz falhas em ConnectorError."""
        try:
            return self._transport(url, body, {"Content-Type": "application/json"},
                                   self.timeout)
        except ConnectorError:
            raise
        except Exception as exc:  # noqa: BLE001
            raise ConnectorError(f"falha no OpenSearch: {exc}") from exc

    def add_event(self, event: Event) -> None:
        """Indexa o evento no indice do tenant."""
        body = json.dumps({
            "@timestamp": event.timestamp.isoformat(),
            "tenant_id": event.tenant_id,
            "source": event.source,
            "id": event.id,
            "raw_ref": event.raw_ref,
            "fields": dict(event.fields),
        }, default=str).encode("utf-8")
        self._call(f"{self.url}/{self._index(event.tenant_id)}/_doc", body)

    def events(self, tenant_id: str, limit: int = 100) -> list[dict[str, Any]]:
        """Consulta os eventos recentes do tenant e devolve no formato do Store."""
        body = json.dumps({
            "size": max(1, int(limit)),
            "sort": [{"@timestamp": {"order": "desc"}}],
            "query": {"term": {"tenant_id": tenant_id}},
        }).encode("utf-8")
        raw = self._call(f"{self.url}/{self._index(tenant_id)}/_search", body)
        try:
            data = json.loads(raw.decode("utf-8") if isinstance(raw, bytes) else raw)
        except (json.JSONDecodeError, UnicodeDecodeError) as exc:
            raise ConnectorError(f"resposta invalida do OpenSearch: {exc}") from exc
        hits = (data.get("hits") or {}).get("hits") or []
        out: list[dict[str, Any]] = []
        for hit in hits:
            src = (hit or {}).get("_source") or {}
            out.append({
                "id": src.get("id", ""),
                "timestamp": src.get("@timestamp", ""),
                "source": src.get("source", ""),
                "fields": src.get("fields", {}),
            })
        return out


_SAFE_IDENT = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")


class ClickHouseBackend:
    """Backend de eventos em ClickHouse via HTTP/JSON, sem dependencia externa.

    Escrita com ``INSERT ... FORMAT JSONEachRow`` e leitura com
    ``SELECT ... WHERE tenant_id = {tenant:String} ORDER BY ts DESC LIMIT n
    FORMAT JSONEachRow``. O tenant vai como parametro de consulta (nao
    interpolado no SQL) e o nome da tabela e validado como identificador.
    Credenciais opcionais sao lidas de variaveis de ambiente nomeadas em
    ``user_env`` e ``key_env`` — nunca em codigo.

    A regra B608 do bandit e suprimida em ``[tool.bandit] skips`` no
    pyproject.toml: o identificador vem de ``_SAFE_IDENT``, o LIMIT e int e
    o tenant vai por parametro — nenhum valor externo entra na query.
    """

    def __init__(self, url: str, table: str = "ori_events",
                 timeout: float = 10.0, allow_private: bool = False,
                 transport: Transport | None = None, resolve_dns: bool = True,
                 user_env: str = "ORI_CH_USER",
                 key_env: str = "ORI_CH_PASSWORD") -> None:
        """Valida URL/tabela e configura o transporte e as credenciais."""
        _validate_url(str(url), allow_private, resolve_dns)
        if not _SAFE_IDENT.match(str(table)):
            raise ConnectorError(f"nome de tabela invalido: {table!r}")
        self.url = str(url).rstrip("/")
        self.table = str(table)
        self.timeout = float(timeout)
        self._transport: Transport = transport or _default_transport
        self._user = os.environ.get(user_env, "")
        self._key = os.environ.get(key_env, "")

    def _headers(self) -> dict[str, str]:
        """Cabecalhos da requisicao, com autenticacao quando configurada."""
        headers = {"Content-Type": "application/json"}
        if self._user:
            headers["X-ClickHouse-User"] = self._user
        if self._key:
            headers["X-ClickHouse-Key"] = self._key
        return headers

    def _call(self, url: str, body: bytes) -> bytes:
        """Executa o POST e traduz falhas em ConnectorError."""
        try:
            return self._transport(url, body, self._headers(), self.timeout)
        except ConnectorError:
            raise
        except Exception as exc:  # noqa: BLE001
            raise ConnectorError(f"falha no ClickHouse: {exc}") from exc

    def add_event(self, event: Event) -> None:
        """Insere o evento como uma linha JSON no formato do ClickHouse."""
        row = {
            "id": event.id,
            "tenant_id": event.tenant_id,
            "ts": event.timestamp.isoformat(),
            "source": event.source,
            "raw_ref": event.raw_ref,
            "fields": json.dumps(dict(event.fields), default=str),
        }
        body = (json.dumps(row, default=str) + "\n").encode("utf-8")
        query = f"INSERT INTO {self.table} FORMAT JSONEachRow"
        self._call(f"{self.url}/?query={quote(query)}", body)

    def events(self, tenant_id: str, limit: int = 100) -> list[dict[str, Any]]:
        """Consulta os eventos recentes do tenant e devolve no formato do Store."""
        size = max(1, int(limit))
        query = (
            f"SELECT id, ts, source, fields FROM {self.table} "
            f"WHERE tenant_id = {{tenant:String}} "
            f"ORDER BY ts DESC LIMIT {size} FORMAT JSONEachRow"
        )
        url = (f"{self.url}/?query={quote(query)}"
               f"&param_tenant={quote(str(tenant_id))}")
        raw = self._call(url, b"")
        text = raw.decode("utf-8", errors="replace") if isinstance(raw, bytes) else str(raw)
        out: list[dict[str, Any]] = []
        for line in text.splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                row = json.loads(line)
            except json.JSONDecodeError as exc:
                raise ConnectorError(f"resposta invalida do ClickHouse: {exc}") from exc
            fields = row.get("fields")
            if isinstance(fields, str):
                try:
                    fields = json.loads(fields)
                except json.JSONDecodeError:
                    fields = {}
            out.append({
                "id": row.get("id", ""),
                "timestamp": row.get("ts", ""),
                "source": row.get("source", ""),
                "fields": fields if isinstance(fields, dict) else {},
            })
        return out


class BackedStore(Store):
    """Store com backend de eventos externo (ex.: OpenSearch, ClickHouse).

    Casos, alertas e auditoria continuam no Store; apenas ``add_event`` e
    ``events`` sao delegados ao backend quando informado.
    """

    def __init__(self, path: str = ":memory:", backend: EventBackend | None = None,
                 max_alerts: int = 5000) -> None:
        """Cria o Store e guarda o backend opcional de eventos."""
        super().__init__(path=path, max_alerts=max_alerts)
        self.backend = backend

    def add_event(self, event: Event) -> None:
        """Delega ao backend quando presente; senao usa a janela em memoria."""
        if self.backend is not None:
            self.backend.add_event(event)
            return
        super().add_event(event)

    def events(self, tenant_id: str, limit: int = 100) -> list[dict[str, Any]]:
        """Consulta no backend quando presente; senao usa a janela em memoria."""
        if self.backend is not None:
            return self.backend.events(tenant_id, limit)
        return super().events(tenant_id, limit)
