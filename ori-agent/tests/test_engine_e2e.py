"""Testes de ponta a ponta do núcleo, auditoria, auto-proteção e métricas."""

from __future__ import annotations

import io
import json
import os
import time
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from tempfile import TemporaryDirectory

from ori_agent.__main__ import main as cli_main
from ori_agent.audit import AuditLog
from ori_agent.crypto import sha256_hex, sign_object
from ori_agent.ecs import validate_event
from ori_agent.engine import AgentEngine
from ori_agent.metrics import Metrics
from ori_agent.queue import read_batch_events
from ori_agent.selfprotect import (
    IntegrityError,
    acquire_singleton,
    check_clock_skew,
    check_permissions,
    verify_manifest,
)
from tests.helpers import KEY, KEY_ID, fake_server, make_config, make_policy


def build_engine(
    tmp: Path,
    port: int,
    *,
    policy_docs: dict[str, dict] | None = None,
    extra: dict | None = None,
) -> AgentEngine:
    config = make_config(tmp, port=port, extra=extra)
    for scope_type, doc in (policy_docs or {}).items():
        config.policy_dir.mkdir(parents=True, exist_ok=True)
        (config.policy_dir / f"{scope_type}.json").write_text(
            json.dumps(doc, ensure_ascii=False), encoding="utf-8"
        )
    engine = AgentEngine(config)
    engine.setup()
    return engine


class EngineTests(unittest.TestCase):
    def setUp(self) -> None:
        self._server_ctx = fake_server()
        self.server = self._server_ctx.__enter__()
        self.addCleanup(self._server_ctx.__exit__, None, None, None)
        self._tmp = TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.tmp = Path(self._tmp.name)

    def engine(self, **kwargs) -> AgentEngine:
        engine = build_engine(self.tmp, self.server.port, **kwargs)
        self.addCleanup(engine.stop)
        return engine

    # ------------------------------------------------------------ envelope
    def test_emit_body_builds_envelope(self) -> None:
        engine = self.engine()
        first = engine.emit_body(
            {"category": "log", "module": "files", "action": "log_line", "raw": {"text": "x"}}
        )
        validate_event(first)
        self.assertEqual(first["schema"], "ori-ecs/v1")
        self.assertEqual(first["tenant_id"], "tnt_test")
        self.assertEqual(first["host_id"], "host_test")
        self.assertEqual(first["seq"], 1)
        self.assertEqual(first["severity"], 4)
        self.assertEqual(len(first["event_id"]), 26)
        self.assertIn("name", first["host"])
        second = engine.emit_body({"category": "log", "module": "files", "action": "log_line"})
        self.assertEqual(second["seq"], 2)
        self.assertGreaterEqual(engine.metrics.get("events_collected_total", module="files"), 2)

    # ------------------------------------------------------------- envio
    def test_flush_and_send_cycle(self) -> None:
        engine = self.engine()
        for index in range(3):
            engine.emit_body(
                {"category": "log", "module": "files", "action": "log_line",
                 "raw": {"text": f"l{index}"}}
            )
        engine._batcher.maybe_flush(force=True)
        self.assertEqual(engine.queue.stats()["depth_batches"], 1)
        sent = engine._send_once()
        self.assertEqual(sent, 1)
        self.assertEqual(len(self.server.batches), 1)
        events = list(read_batch_events(self.server.batches[0]["body"]))
        self.assertEqual(len(events), 3)
        self.assertEqual(engine.queue.stats()["depth_batches"], 0)
        self.assertGreaterEqual(engine.metrics.get("events_sent_total"), 3)
        self.assertGreater(engine.metrics.get("last_ack_ts"), 0)

    def test_retry_on_server_error(self) -> None:
        engine = self.engine()
        self.server.status = 500
        engine.emit_body({"category": "log", "module": "files", "action": "log_line"})
        engine._batcher.maybe_flush(force=True)
        engine._send_once()
        stats = engine.queue.stats()
        self.assertEqual(stats["depth_batches"], 1)
        self.assertEqual(engine.queue.take(5), [])
        later = engine.queue.take(5, now=time.time() + 1000)
        self.assertEqual(len(later), 1)
        self.assertEqual(later[0]["attempts"], 1)

    def test_split_on_payload_too_large(self) -> None:
        engine = self.engine()
        self.server.status = 413
        for index in range(4):
            engine.emit_body(
                {"category": "log", "module": "files", "action": "log_line",
                 "raw": {"text": f"l{index}"}}
            )
        engine._batcher.maybe_flush(force=True)
        engine._send_once()
        self.assertEqual(engine.metrics.get("batch_splits_total"), 1)
        self.assertEqual(engine.queue.stats()["depth_batches"], 2)
        self.server.status = 202
        engine._send_once()
        self.assertEqual(engine.queue.stats()["depth_batches"], 0)
        counts = [
            int({k.lower(): v for k, v in batch["headers"].items()}["x-ori-event-count"])
            for batch in self.server.batches[-2:]
        ]
        self.assertEqual(counts, [2, 2])

    # --------------------------------------------------------- correlação
    def test_correlation_signal_is_enqueued(self) -> None:
        rule = {
            "id": "R1",
            "name": "Processo observado",
            "enabled": True,
            "severity": 6,
            "window_seconds": 60,
            "match": {"all": [{"field": "action", "op": "eq", "value": "process_start"}]},
            "threshold": {"count": 1, "group_by": ["host_id"]},
            "emit": {"action": "signal_raised"},
            "suppress_seconds": 0,
        }
        policy = make_policy(
            version=1,
            body={"correlation": {"enabled": True, "rules": [rule]}},
        )
        engine = self.engine(policy_docs={"host": policy})
        self.assertEqual(engine.policy.version, 1)
        self.assertEqual(engine.correlator.active_rule_count, 1)
        engine.emit_body({"category": "edr", "module": "edr.process", "action": "process_start"})
        engine._batcher.maybe_flush(force=True)
        batches = engine.queue.take(1)
        events = list(read_batch_events(batches[0]["body"]))
        self.assertEqual(len(events), 2)
        xdr = [e for e in events if e["category"] == "xdr"]
        self.assertEqual(len(xdr), 1)
        self.assertEqual(xdr[0]["module"], "correlate")
        self.assertEqual(xdr[0]["correlation"]["rule_id"], "R1")
        self.assertEqual(xdr[0]["severity"], 6)

    # ------------------------------------------------------------- política
    def test_policy_fetch_applies_signed_policy(self) -> None:
        engine = self.engine()
        self.server.policy_docs = [make_policy(version=7, body={"quiet_mode": True})]
        self.assertTrue(engine._fetch_policy_once())
        self.assertEqual(engine.policy.version, 7)
        self.assertTrue(engine.quiet_mode)
        applied = json.loads(
            (engine.config.policy_dir / "policy.applied.json").read_text(encoding="utf-8")
        )
        self.assertEqual(applied["version"], 7)

    def test_policy_fetch_rejects_bad_signature(self) -> None:
        engine = self.engine()
        doc = make_policy(version=9, body={"quiet_mode": True})
        doc["body"]["quiet_mode"] = False
        self.server.policy_docs = [doc]
        self.assertFalse(engine._fetch_policy_once())
        self.assertEqual(engine.policy.version, 0)

    def test_policy_rollback_when_application_fails(self) -> None:
        engine = self.engine()
        original = engine.policy.body
        bad_body = json.loads(json.dumps(original))
        bad_body["modules"] = {"files": {"enabled": True, "paths": 123}}
        previous = (engine.policy.version, original)
        with self.assertRaises(Exception):
            engine._apply_policy_body(bad_body)
        engine.policy.rollback(previous)
        self.assertEqual(engine.policy.version, 0)

    # ----------------------------------------------------------- heartbeat
    def test_heartbeat_payload(self) -> None:
        engine = self.engine()
        engine.emit_body({"category": "log", "module": "files", "action": "log_line"})
        result = engine._heartbeat_once()
        self.assertEqual(result["status"], 200)
        self.assertEqual(len(self.server.heartbeats), 1)
        payload = self.server.heartbeats[0]
        self.assertEqual(payload["host_id"], "host_test")
        self.assertEqual(payload["tenant_id"], "tnt_test")
        self.assertIn("agent_version", payload)
        self.assertIn("queue", payload)
        self.assertIn("modules", payload)
        self.assertIn("metrics", payload)
        self.assertEqual(engine.metrics.get("heartbeat_ok_total"), 1)

    # ---------------------------------------------------------- atualização
    def test_update_staging_verifies_signature_and_hash(self) -> None:
        engine = self.engine()
        blob = b"conteudo-de-atualizacao-simulado"
        manifest = {
            "version": "1.2.0",
            "url": "/download/update.tar.gz",
            "sha256": sha256_hex(blob),
            "channel": "stable",
        }
        manifest["signature"] = {
            "alg": "HMAC-SHA256", "key_id": KEY_ID,
            "value": sign_object(KEY, manifest),
        }
        self.server.update_manifest = manifest
        self.server.update_blob = blob
        staged = engine._check_update("stable")
        self.assertIsNotNone(staged)
        target = engine.config.data_dir / "update" / "ori-agent-1.2.0.tar.gz"
        self.assertTrue(target.is_file())
        self.assertEqual(target.read_bytes(), blob)
        self.assertGreaterEqual(engine.metrics.get("update_staged_total"), 1)

    def test_update_rejected_when_hash_mismatch(self) -> None:
        engine = self.engine()
        manifest = {
            "version": "1.3.0",
            "url": "/download/update.tar.gz",
            "sha256": "0" * 64,
            "channel": "stable",
        }
        manifest["signature"] = {
            "alg": "HMAC-SHA256", "key_id": KEY_ID,
            "value": sign_object(KEY, manifest),
        }
        self.server.update_manifest = manifest
        self.server.update_blob = b"outro-conteudo"
        self.assertIsNone(engine._check_update("stable"))
        self.assertGreaterEqual(engine.metrics.get("update_rejected_total"), 1)

    # -------------------------------------------------------------- ações
    def test_actions_closed_set(self) -> None:
        engine = self.engine()
        denied = engine.execute_action("run_command", "id")
        self.assertFalse(denied["ok"])
        verbosity = engine.execute_action("set_verbosity", "debug")
        self.assertTrue(verbosity["ok"])
        self.assertEqual(engine.config.get("log_level"), "debug")
        missing = engine.execute_action("pause_module", "files")
        self.assertFalse(missing["ok"])
        diagnostics = engine.execute_action("collect_diagnostics")
        self.assertTrue(diagnostics["ok"])
        path = Path(diagnostics["path"])
        self.assertTrue(path.is_file())
        content = json.loads(path.read_text(encoding="utf-8"))
        self.assertEqual(content["host_id"], "host_test")
        self.assertTrue(content["audit"]["ok"])
        flushed = engine.execute_action("flush_queue")
        self.assertTrue(flushed["ok"])
        audit_text = engine.config.audit_path.read_text(encoding="utf-8")
        self.assertIn("denied", audit_text)

    def test_module_pause_and_resume(self) -> None:
        log = self.tmp / "app.log"
        log.write_text("linha\n", encoding="utf-8")
        policy = make_policy(
            version=2,
            body={
                "modules": {
                    "files": {
                        "enabled": True, "paths": [str(log)],
                        "read_from_end": False, "poll_seconds": 0.05,
                    }
                }
            },
        )
        engine = self.engine(policy_docs={"host": policy})
        self.assertIn("files", engine._collectors)
        paused = engine.execute_action("pause_module", "files")
        self.assertTrue(paused["ok"])
        self.assertTrue(paused["paused"])
        resumed = engine.execute_action("resume_module", "files")
        self.assertTrue(resumed["ok"])
        self.assertFalse(resumed["paused"])

    # ------------------------------------------------------------ métricas
    def test_default_metric_providers_registered(self) -> None:
        engine = self.engine()
        snapshot = engine.metrics.snapshot()
        self.assertIn("cpu_seconds_total", snapshot)
        self.assertIn("rss_bytes", snapshot)
        self.assertIn("disk_free_bytes", snapshot)
        self.assertIn("agent_uptime_seconds", snapshot)

    # ----------------------------------------------------------------- CLI
    def test_cli_self_test(self) -> None:
        buffer = io.StringIO()
        with redirect_stdout(buffer):
            code = cli_main(["self-test"])
        self.assertEqual(code, 0, buffer.getvalue())
        report = json.loads(buffer.getvalue())
        self.assertTrue(report["ok"])
        for name in ("crypto", "ecs", "policy_signature", "correlate", "queue",
                     "audit_chain", "backoff", "collector_simulated",
                     "collector_files", "collector_files_offset"):
            self.assertIs(report["checks"].get(name), True, f"falhou: {name}")


class AuditTests(unittest.TestCase):
    def test_chain_and_tamper_detection(self) -> None:
        with TemporaryDirectory() as tmp:
            path = Path(tmp) / "audit.jsonl"
            audit = AuditLog(path)
            audit.record("engine", "start", "host", "ok")
            audit.record("policy", "apply", "v1", "ok")
            ok, lines, error = audit.verify()
            self.assertTrue(ok)
            self.assertEqual(lines, 2)
            self.assertIsNone(error)

            raw = path.read_text(encoding="utf-8").splitlines()
            raw[0] = raw[0].replace('"ok"', '"no"')
            path.write_text("\n".join(raw) + "\n", encoding="utf-8")
            ok, _, error = AuditLog(path).verify()
            self.assertFalse(ok)
            self.assertIn("linha 1", error or "")

    def test_missing_file_is_considered_intact(self) -> None:
        with TemporaryDirectory() as tmp:
            ok, lines, error = AuditLog(Path(tmp) / "audit.jsonl").verify()
            self.assertTrue(ok)
            self.assertEqual(lines, 0)
            self.assertIsNone(error)


class SelfProtectTests(unittest.TestCase):
    def test_singleton_lock(self) -> None:
        with TemporaryDirectory() as tmp:
            path = Path(tmp) / "agent.lock"
            fd = acquire_singleton(path)
            try:
                with self.assertRaises(IntegrityError):
                    acquire_singleton(path)
            finally:
                os.close(fd)

    def test_permission_check(self) -> None:
        with TemporaryDirectory() as tmp:
            directory = Path(tmp) / "data"
            directory.mkdir()
            os.chmod(directory, 0o700)
            self.assertEqual(check_permissions(directory), [])
            os.chmod(directory, 0o755)
            self.assertTrue(check_permissions(directory))

    def test_manifest_verification(self) -> None:
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "a.py").write_text("print(1)", encoding="utf-8")
            manifest = {"files": {"a.py": sha256_hex(b"print(1)")}}
            self.assertEqual(verify_manifest(root, manifest), [])
            self.assertTrue(verify_manifest(root, {"files": {"a.py": "0" * 64}}))
            self.assertTrue(verify_manifest(root, {"files": {"b.py": "0" * 64}}))

    def test_clock_skew(self) -> None:
        self.assertEqual(check_clock_skew(100.0, 90.0), 10.0)
        self.assertEqual(check_clock_skew(100.0, 105.0), 0.0)
        self.assertEqual(check_clock_skew(None, 105.0), 0.0)


class MetricsTests(unittest.TestCase):
    def test_counters_labels_and_providers(self) -> None:
        metrics = Metrics()
        metrics.inc("events", 2, module="files")
        metrics.inc("events", 1, module="files")
        self.assertEqual(metrics.get("events", module="files"), 3)
        metrics.set("policy_version", 4)
        metrics.register_provider("bad", lambda: 1 / 0)
        metrics.register_provider("good", lambda: {"a": 1})
        snapshot = metrics.snapshot()
        self.assertEqual(snapshot["policy_version"], 4)
        self.assertTrue(str(snapshot["bad"]).startswith("error:"))
        self.assertEqual(snapshot["good"], {"a": 1})
        self.assertIn("agent_uptime_seconds", snapshot)


if __name__ == "__main__":
    unittest.main()