"""Testes dos backends de eventos (offline: transporte injetado)."""
from __future__ import annotations

import json
import unittest
from datetime import datetime, timezone

from orisiem.backends import BackedStore, EventBackend, OpenSearchBackend
from orisiem.errors import ConnectorError
from orisiem.models import Event

NOW = datetime(2026, 12, 26, 12, 0, tzinfo=timezone.utc)
SEARCH_OK = json.dumps({
    "hits": {"hits": [
        {"_source": {"id": "e1", "@timestamp": "2026-12-26T12:00:00+00:00",
                     "source": "json", "fields": {"source.ip": "203.0.113.5"}}},
    ]}
}).encode("utf-8")


def make_backend(transport, **kwargs) -> OpenSearchBackend:
    """Cria backend HTTPS publico sem DNS (testes offline)."""
    return OpenSearchBackend("https://os.exemplo.invalid", transport=transport,
                             resolve_dns=False, **kwargs)


class FakeTransport:
    """Transporte falso que grava as chamadas e devolve a resposta dada."""

    def __init__(self, response: bytes = b"{}"):
        self.calls: list[tuple[str, bytes, dict, float]] = []
        self.response = response

    def __call__(self, url: str, body: bytes, headers: dict, timeout: float) -> bytes:
        self.calls.append((url, body, headers, timeout))
        return self.response


class TestOpenSearchBackend(unittest.TestCase):
    """Backend REST do OpenSearch."""

    def test_recusa_http_por_padrao(self):
        """Sem allow_private, URL http e recusada."""
        with self.assertRaises(ConnectorError):
            OpenSearchBackend("http://localhost:9200")

    def test_recusa_host_local_por_padrao(self):
        """Sem allow_private, host localhost e recusado."""
        with self.assertRaises(ConnectorError):
            OpenSearchBackend("https://localhost:9200")

    def test_recusa_ip_interno_por_padrao(self):
        """Sem allow_private, IP loopback e recusado."""
        with self.assertRaises(ConnectorError):
            OpenSearchBackend("https://127.0.0.1:9200")

    def test_allow_private_aceita_http_local(self):
        """Com allow_private, cluster local http e aceito."""
        backend = OpenSearchBackend("http://localhost:9200/", allow_private=True,
                                    transport=FakeTransport())
        self.assertEqual(backend.url, "http://localhost:9200")

    def test_hostname_publico_com_resolucao_desligada(self):
        """Hostname publico e aceito quando resolve_dns=False."""
        backend = make_backend(FakeTransport())
        self.assertEqual(backend.url, "https://os.exemplo.invalid")

    def test_add_event_indexa_no_indice_do_tenant(self):
        """add_event faz POST no indice do tenant com tenant_id no documento."""
        transport = FakeTransport()
        backend = make_backend(transport)
        backend.add_event(Event(fields={"source.ip": "203.0.113.5"}, timestamp=NOW,
                                source="json", tenant_id="Cliente A"))
        url, body, headers, _ = transport.calls[0]
        self.assertEqual(url, "https://os.exemplo.invalid/ori-events-cliente_a/_doc")
        self.assertEqual(headers["Content-Type"], "application/json")
        doc = json.loads(body)
        self.assertEqual(doc["tenant_id"], "Cliente A")
        self.assertEqual(doc["fields"]["source.ip"], "203.0.113.5")

    def test_events_consulta_e_mapeia_hits(self):
        """events faz _search e devolve o formato do Store."""
        transport = FakeTransport(SEARCH_OK)
        backend = make_backend(transport)
        items = backend.events("t1", limit=10)
        url, body, _, _ = transport.calls[0]
        self.assertTrue(url.endswith("/ori-events-t1/_search"))
        query = json.loads(body)
        self.assertEqual(query["size"], 10)
        self.assertEqual(query["query"]["term"]["tenant_id"], "t1")
        self.assertEqual(len(items), 1)
        self.assertEqual(items[0]["id"], "e1")
        self.assertEqual(items[0]["fields"]["source.ip"], "203.0.113.5")

    def test_resposta_invalida_vira_connector_error(self):
        """Corpo que nao e JSON levanta ConnectorError."""
        backend = make_backend(FakeTransport(b"<html>erro</html>"))
        with self.assertRaises(ConnectorError):
            backend.events("t1")

    def test_falha_de_transporte_vira_connector_error(self):
        """Excecao do transporte e traduzida para ConnectorError."""
        def boom(*_args):
            raise OSError("conexao recusada")

        backend = make_backend(boom)
        with self.assertRaises(ConnectorError):
            backend.add_event(Event(fields={}, tenant_id="t1"))

    def test_satisfaz_protocolo(self):
        """OpenSearchBackend cumpre o protocolo EventBackend."""
        self.assertIsInstance(make_backend(FakeTransport()), EventBackend)


class TestBackedStore(unittest.TestCase):
    """Store com backend externo de eventos."""

    def test_delega_eventos_ao_backend(self):
        """add_event e events passam pelo backend; casos seguem no Store."""
        transport = FakeTransport(SEARCH_OK)
        backend = make_backend(transport)
        store = BackedStore(backend=backend)
        store.add_event(Event(fields={"source.ip": "203.0.113.5"}, tenant_id="t1"))
        self.assertEqual(len(transport.calls), 1)
        self.assertEqual(len(store.events("t1")), 1)
        case = store.create_case("t1", "caso", "high")
        self.assertEqual(store.get_case("t1", case["id"])["title"], "caso")

    def test_sem_backend_usa_memoria(self):
        """Sem backend, BackedStore se comporta como Store."""
        store = BackedStore()
        store.add_event(Event(fields={"source.ip": "203.0.113.5"}, tenant_id="t1"))
        self.assertEqual(len(store.events("t1")), 1)
        self.assertEqual(store.events("t2"), [])


if __name__ == "__main__":
    unittest.main()
