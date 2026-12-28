"""Testes do transporte: mTLS configurado, token, lote gzip, backoff e erros."""

from __future__ import annotations

import gzip
import json
import ssl
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from ori_agent.transport import Transport, TransportError, backoff_delay
from tests.helpers import fake_server, make_config


class BackoffTests(unittest.TestCase):
    def test_backoff_bounds(self) -> None:
        for attempt in range(1, 8):
            delay = backoff_delay(attempt, base=2, cap=300)
            ceiling = min(300.0, 2.0 * (2 ** (attempt - 1)))
            self.assertGreater(delay, 0)
            self.assertLessEqual(delay, ceiling)
            self.assertGreaterEqual(delay, ceiling * 0.5 - 0.01)

    def test_backoff_capped(self) -> None:
        for _ in range(20):
            self.assertLessEqual(backoff_delay(20, base=2, cap=30), 30.0)


class TransportTests(unittest.TestCase):
    def test_send_batch_headers_and_body(self) -> None:
        with fake_server() as server, TemporaryDirectory() as tmp:
            config = make_config(Path(tmp), port=server.port, token="tok-xyz")
            transport = Transport(config)
            body = gzip.compress(b'{"seq":1}\n{"seq":2}\n')
            result = transport.send_batch(body, batch_id="b-1", n_events=2)
            self.assertEqual(result["status"], 202)
            self.assertEqual(result["accepted"], 2)
            self.assertEqual(len(server.batches), 1)
            headers = server.record_headers(0)
            self.assertEqual(headers["authorization"], "Bearer tok-xyz")
            self.assertEqual(headers["x-ori-tenant"], "tnt_test")
            self.assertEqual(headers["x-ori-host"], "host_test")
            self.assertEqual(headers["content-encoding"], "gzip")
            self.assertEqual(headers["content-type"], "application/x-ndjson")
            sent = gzip.decompress(server.batches[0]["body"])
            events = [json.loads(line) for line in sent.splitlines() if line]
            self.assertEqual([e["seq"] for e in events], [1, 2])

    def test_heartbeat_and_policy_fetch(self) -> None:
        with fake_server() as server, TemporaryDirectory() as tmp:
            config = make_config(Path(tmp), port=server.port)
            transport = Transport(config)
            result = transport.heartbeat({"host_id": "host_test"})
            self.assertEqual(result["status"], 200)
            self.assertEqual(server.heartbeats[0]["host_id"], "host_test")
            server.policy_docs = [{"version": 3}]
            fetched = transport.fetch_policy("host_test")
            self.assertEqual(fetched["status"], 200)
            self.assertEqual(fetched["payload"]["policies"][0]["version"], 3)

    def test_server_error_status_is_returned(self) -> None:
        with fake_server() as server, TemporaryDirectory() as tmp:
            server.status = 500
            config = make_config(Path(tmp), port=server.port)
            transport = Transport(config)
            result = transport.send_batch(b"x", batch_id="b", n_events=1)
            self.assertEqual(result["status"], 500)

    def test_missing_token_raises(self) -> None:
        with fake_server() as server, TemporaryDirectory() as tmp:
            config = make_config(Path(tmp), port=server.port)
            config.token_path.unlink()
            transport = Transport(config)
            with self.assertRaises(TransportError):
                transport.send_batch(b"x", batch_id="b", n_events=1)

    def test_connection_error_raises(self) -> None:
        with TemporaryDirectory() as tmp:
            config = make_config(Path(tmp), base_url="http://127.0.0.1:1")
            transport = Transport(config)
            with self.assertRaises(TransportError):
                transport.send_batch(b"x", batch_id="b", n_events=1)

    def test_update_manifest_and_download(self) -> None:
        with fake_server() as server, TemporaryDirectory() as tmp:
            server.update_manifest = {"version": "1.2.0", "url": "/download/update.tar.gz"}
            server.update_blob = b"conteudo-binario"
            config = make_config(Path(tmp), port=server.port)
            transport = Transport(config)
            manifest = transport.fetch_update_manifest("stable")
            self.assertEqual(manifest["status"], 200)
            self.assertEqual(manifest["payload"]["manifest"]["version"], "1.2.0")
            self.assertEqual(transport.download("/download/update.tar.gz"), b"conteudo-binario")

    def test_ssl_context_requires_verification(self) -> None:
        with TemporaryDirectory() as tmp:
            config = make_config(Path(tmp), base_url="https://ingest.example.invalid")
            context = Transport(config)._ssl_context()
            self.assertEqual(context.verify_mode, ssl.CERT_REQUIRED)
            self.assertTrue(context.check_hostname)
            self.assertGreaterEqual(context.minimum_version, ssl.TLSVersion.TLSv1_2)


if __name__ == "__main__":
    unittest.main()