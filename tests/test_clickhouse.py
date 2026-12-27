"""Testes do backend ClickHouse (offline: transporte injetado)."""
from __future__ import annotations

import json
import os
import unittest
from datetime import datetime, timezone
from unittest.mock import patch

from orisiem.backends import BackedStore, ClickHouseBackend, EventBackend
from orisiem.errors import ConnectorError
from orisiem.models import Event

NOW = datetime(2026, 12, 26, 12, 0, tzinfo=timezone.utc)
ROWS = (json.dumps({"id": "e1", "ts": "2026-12-26T12:00:00+00:00",
                    "source": "json",
                    "fields": "{\"source.ip\": \"203.0.113.5\"}"}) + "\n").encode()


def make_backend(transport, **kwargs) -> ClickHouseBackend:
    """Cria backend HTTPS publico sem DNS (testes offline)."""
    kwargs.setdefault("resolve_dns", False)
    return ClickHouseBackend("https://ch.exemplo.invalid", transport=transport,
                             **kwargs)


class FakeTransport:
    """Transporte falso que grava as chamadas e devolve a resposta."""

    def __init__(self, response: bytes = b""):
        self.calls: list[tuple[str, bytes, dict, float]] = []
        self.response = response

    def __call__(self, url: str, body: bytes, headers: dict, timeout: float) -> bytes:
        self.calls.append((url, body, headers, timeout))
        return self.response


class TestClickHouseBackend(unittest.TestCase):
    """Backend HTTP/JSON do ClickHouse."""

    def test_recusa_http_por_padrao(self):
        """Sem allow_private, URL http e recusada."""
        with self.assertRaises(ConnectorError):
            ClickHouseBackend("http://localhost:8123")

    def test_recusa_tabela_invalida(self):
        """Nome de tabela fora do padrao de identificador e recusado."""
        with self.assertRaises(ConnectorError):
            make_backend(FakeTransport(), table="ori; DROP TABLE x")

    def test_allow_private_aceita_http_local(self):
        """Com allow_private, cluster local http e aceito."""
        backend = ClickHouseBackend("http://localhost:8123/", allow_private=True,
                                    transport=FakeTransport())
        self.assertEqual(backend.url, "http://localhost:8123")

    def test_add_event_insere_json_each_row(self):
        """add_event faz INSERT FORMAT JSONEachRow com a linha do evento."""
        transport = FakeTransport()
        backend = make_backend(transport)
        backend.add_event(Event(fields={"source.ip": "203.0.113.5"}, timestamp=NOW,
                                source="json", tenant_id="t1"))
        url, body, headers, _ = transport.calls[0]
        self.assertIn("INSERT%20INTO%20ori_events%20FORMAT%20JSONEachRow", url)
        self.assertEqual(headers["Content-Type"], "application/json")
        row = json.loads(body.decode().strip())
        self.assertEqual(row["tenant_id"], "t1")
        self.assertEqual(json.loads(row["fields"])["source.ip"], "203.0.113.5")

    def test_events_consulta_com_parametro_de_tenant(self):
        """events faz SELECT com {tenant:String} como parametro, nao interpolado."""
        transport = FakeTransport(ROWS)
        backend = make_backend(transport)
        items = backend.events("t1", limit=10)
        url, _, _, _ = transport.calls[0]
        self.assertIn("WHERE%20tenant_id%20%3D%20%7Btenant%3AString%7D", url)
        self.assertIn("param_tenant=t1", url)
        self.assertIn("LIMIT%2010", url)
        self.assertEqual(len(items), 1)
        self.assertEqual(items[0]["id"], "e1")
        self.assertEqual(items[0]["fields"]["source.ip"], "203.0.113.5")

    def test_tenant_com_aspas_e_escapado(self):
        """Tenant com aspas vai codificado no parametro, sem quebrar o SQL."""
        transport = FakeTransport(b"")
        backend = make_backend(transport)
        backend.events("t'1", limit=1)
        url = transport.calls[0][0]
        self.assertNotIn("t'1", url)
        self.assertIn("param_tenant=t%271", url)

    def test_resposta_vazia_devolve_lista_vazia(self):
        """Resposta sem linhas devolve lista vazia."""
        self.assertEqual(make_backend(FakeTransport(b"")).events("t1"), [])

    def test_resposta_invalida_vira_connector_error(self):
        """Linha que nao e JSON levanta ConnectorError."""
        with self.assertRaises(ConnectorError):
            make_backend(FakeTransport(b"<html>erro</html>")).events("t1")

    def test_falha_de_transporte_vira_connector_error(self):
        """Excecao do transporte e traduzida para ConnectorError."""
        def boom(*_args):
            raise OSError("conexao recusada")

        with self.assertRaises(ConnectorError):
            make_backend(boom).add_event(Event(fields={}, tenant_id="t1"))

    def test_credenciais_vem_do_ambiente(self):
        """Usuario e chave sao lidos de variaveis de ambiente nomeadas."""
        transport = FakeTransport()
        with patch.dict(os.environ, {"ORI_CH_USER": "ana", "ORI_CH_PASSWORD": "x"}):
            backend = make_backend(transport)
            backend.add_event(Event(fields={}, tenant_id="t1"))
        headers = transport.calls[0][2]
        self.assertEqual(headers.get("X-ClickHouse-User"), "ana")
        self.assertEqual(headers.get("X-ClickHouse-Key"), "x")

    def test_satisfaz_protocolo(self):
        """ClickHouseBackend cumpre o protocolo EventBackend."""
        self.assertIsInstance(make_backend(FakeTransport()), EventBackend)

    def test_backed_store_com_clickhouse(self):
        """BackedStore delega eventos ao ClickHouse e mantem casos no Store."""
        transport = FakeTransport(ROWS)
        store = BackedStore(backend=make_backend(transport))
        store.add_event(Event(fields={"source.ip": "203.0.113.5"}, tenant_id="t1"))
        self.assertEqual(len(transport.calls), 1)
        self.assertEqual(len(store.events("t1")), 1)
        case = store.create_case("t1", "caso", "high")
        self.assertEqual(store.get_case("t1", case["id"])["title"], "caso")


if __name__ == "__main__":
    unittest.main()
