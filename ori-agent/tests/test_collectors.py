"""Testes dos coletores: tar de arquivo, syslog, journald, eventos, EDR, AV, inventário."""

from __future__ import annotations

import json
import os
import shutil
import socket
import time
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from ori_agent.collectors import (
    REGISTRY,
    AvCollector,
    CollectorContext,
    EdrCollector,
    FileTailer,
    FilesCollector,
    InventoryCollector,
    JournaldCollector,
    SimulatedCollector,
    SyslogCollector,
    UnknownCollectorError,
    WindowsEventCollector,
    create_collector,
    decode_proc_net_address,
    describe,
    parse_syslog,
)
from ori_agent.config import StateStore


def make_ctx(state: StateStore | None = None) -> CollectorContext:
    return CollectorContext(
        tenant_id="tnt_test",
        host_id="host_test",
        host_profile={"name": "testhost", "os": "linux", "ip": []},
        state=state,
    )


class FileTailerTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.tmp = Path(self._tmp.name)
        self.state = StateStore(self.tmp / "state.json")

    def _tailer(self, path: Path, **kwargs) -> FileTailer:
        kwargs.setdefault("read_from_end", False)
        return FileTailer(path, self.state, **kwargs)

    def test_reads_existing_lines_on_first_call(self) -> None:
        path = self.tmp / "a.log"
        path.write_text("um\ndois\n", encoding="utf-8")
        result = self._tailer(path).read()
        self.assertEqual(result.lines, ["um", "dois"])
        self.assertFalse(result.rotated)
        self.assertFalse(result.truncated)

    def test_offset_prevents_duplicates(self) -> None:
        path = self.tmp / "a.log"
        path.write_text("um\n", encoding="utf-8")
        tailer = self._tailer(path)
        self.assertEqual(tailer.read().lines, ["um"])
        self.assertEqual(tailer.read().lines, [])
        with path.open("a", encoding="utf-8") as fh:
            fh.write("dois\n")
        self.assertEqual(tailer.read().lines, ["dois"])

    def test_read_from_end_skips_existing(self) -> None:
        path = self.tmp / "a.log"
        path.write_text("antigo\n", encoding="utf-8")
        tailer = self._tailer(path, read_from_end=True)
        self.assertEqual(tailer.read().lines, [])
        with path.open("a", encoding="utf-8") as fh:
            fh.write("novo\n")
        self.assertEqual(tailer.read().lines, ["novo"])

    def test_partial_line_is_not_consumed(self) -> None:
        path = self.tmp / "a.log"
        path.write_text("sem-quebra", encoding="utf-8")
        tailer = self._tailer(path)
        self.assertEqual(tailer.read().lines, [])
        with path.open("a", encoding="utf-8") as fh:
            fh.write("\n")
        self.assertEqual(tailer.read().lines, ["sem-quebra"])

    def test_rotation_by_inode(self) -> None:
        path = self.tmp / "a.log"
        path.write_text("um\n", encoding="utf-8")
        tailer = self._tailer(path)
        self.assertEqual(tailer.read().lines, ["um"])
        os.replace(path, self.tmp / "a.log.1")
        path.write_text("novo\n", encoding="utf-8")
        result = tailer.read()
        self.assertTrue(result.rotated)
        self.assertEqual(result.lines, ["novo"])
        self.assertEqual(tailer.rotations, 1)

    def test_truncation_detected(self) -> None:
        path = self.tmp / "a.log"
        path.write_text("aaaa\nbbbb\n", encoding="utf-8")
        tailer = self._tailer(path)
        self.assertEqual(len(tailer.read().lines), 2)
        path.write_text("c\n", encoding="utf-8")
        result = tailer.read()
        self.assertTrue(result.truncated)
        self.assertEqual(result.lines, ["c"])
        self.assertEqual(tailer.truncations, 1)

    def test_multiline_records(self) -> None:
        path = self.tmp / "a.log"
        path.write_text("2026-01-01 inicio\n  continuacao\n2026-01-02 outro\n", encoding="utf-8")
        tailer = self._tailer(path, multiline_start=r"^\d{4}-\d{2}-\d{2}")
        self.assertEqual(tailer.read().lines, ["2026-01-01 inicio\n  continuacao"])
        self.assertEqual(tailer.flush(), ["2026-01-02 outro"])

    def test_long_line_is_truncated_to_limit(self) -> None:
        path = self.tmp / "a.log"
        path.write_text("x" * 100 + "\n", encoding="utf-8")
        result = self._tailer(path, max_line_bytes=32).read()
        self.assertEqual(len(result.lines[0]), 32)

    def test_missing_file_returns_empty(self) -> None:
        result = self._tailer(self.tmp / "nao-existe.log").read()
        self.assertEqual(result.lines, [])
        self.assertFalse(result.rotated)


class FilesCollectorTests(unittest.TestCase):
    def test_lines_offset_and_rotation_event(self) -> None:
        with TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            log = tmp_path / "app.log"
            log.write_text("linha 1\nlinha 2\n", encoding="utf-8")
            ctx = make_ctx(StateStore(tmp_path / "state.json"))
            collector = FilesCollector(ctx)
            collector.configure(
                {"paths": [str(log)], "read_from_end": False, "poll_seconds": 0.1}
            )
            events = list(collector.collect())
            self.assertEqual([e["action"] for e in events], ["log_line", "log_line"])
            self.assertEqual(events[0]["raw"]["text"], "linha 1")
            self.assertEqual(events[0]["module"], "files")
            self.assertEqual(events[0]["category"], "log")
            self.assertEqual(list(collector.collect()), [])

            os.replace(log, tmp_path / "app.log.1")
            log.write_text("nova linha\n", encoding="utf-8")
            events = list(collector.collect())
            actions = [e["action"] for e in events]
            self.assertIn("file_rotated", actions)
            self.assertEqual(events[-1]["raw"]["text"], "nova linha")
            health = collector.health()
            self.assertIn("lines_read", health["counters"])
            self.assertGreaterEqual(health["counters"]["lines_read"], 3)

    def test_glob_pattern(self) -> None:
        with TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            (tmp_path / "a.log").write_text("a\n", encoding="utf-8")
            (tmp_path / "b.log").write_text("b\n", encoding="utf-8")
            ctx = make_ctx(StateStore(tmp_path / "state.json"))
            collector = FilesCollector(ctx)
            collector.configure(
                {"paths": [str(tmp_path / "*.log")], "read_from_end": False, "poll_seconds": 0.1}
            )
            events = list(collector.collect())
            self.assertEqual(len(events), 2)


class SyslogTests(unittest.TestCase):
    def test_parse_rfc5424(self) -> None:
        parsed = parse_syslog(
            "<34>1 2026-01-01T00:00:00Z host1 app 123 ID47 - hello world",
            now=1000.0,
        )
        self.assertEqual(parsed["rfc"], "rfc5424")
        self.assertEqual(parsed["facility"], "auth")
        self.assertEqual(parsed["severity_ori"], 8)
        self.assertEqual(parsed["app"], "app")
        self.assertEqual(parsed["procid"], "123")
        self.assertEqual(parsed["msgid"], "ID47")
        self.assertIsNone(parsed["structured_data"])
        self.assertEqual(parsed["message"], "hello world")

    def test_parse_rfc3164(self) -> None:
        parsed = parse_syslog("<34>Oct 11 22:14:15 mymachine su[123]: 'su root' failed", now=1000.0)
        self.assertEqual(parsed["rfc"], "rfc3164")
        self.assertEqual(parsed["hostname"], "mymachine")
        self.assertEqual(parsed["app"], "su")
        self.assertEqual(parsed["procid"], "123")
        self.assertEqual(parsed["message"], "'su root' failed")

    def test_parse_freeform(self) -> None:
        parsed = parse_syslog("<13>texto livre", now=1000.0)
        self.assertEqual(parsed["rfc"], "unknown")
        self.assertEqual(parsed["severity_ori"], 5)
        self.assertEqual(parsed["message"], "texto livre")

    def test_feed_builds_ori_event(self) -> None:
        collector = SyslogCollector(make_ctx())
        body = collector.feed("<34>1 2026-01-01T00:00:00Z host1 app 123 ID47 - hello")
        self.assertEqual(body["module"], "syslog")
        self.assertEqual(body["action"], "log_line")
        self.assertEqual(body["severity"], 8)
        self.assertEqual(body["process"]["name"], "app")
        self.assertEqual(body["process"]["pid"], 123)
        self.assertEqual(body["host"]["name"], "host1")
        self.assertEqual(body["labels"]["rfc"], "rfc5424")
        self.assertEqual(body["raw"]["text"], "hello")

    def test_file_mode(self) -> None:
        with TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            path = tmp_path / "messages"
            path.write_text(
                "<34>1 2026-01-01T00:00:00Z host1 app 1 - - primeiro\n"
                "<13>texto livre\n",
                encoding="utf-8",
            )
            ctx = make_ctx(StateStore(tmp_path / "state.json"))
            collector = SyslogCollector(ctx)
            collector.configure(
                {"path": str(path), "read_from_end": False, "poll_seconds": 0.1}
            )
            events = list(collector.collect())
            self.assertEqual(len(events), 2)
            self.assertEqual(events[0]["labels"]["transport"], "file")
            self.assertEqual(events[0]["severity"], 8)
            self.assertEqual(events[1]["severity"], 5)

    def test_udp_listener(self) -> None:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
            probe.bind(("127.0.0.1", 0))
            port = probe.getsockname()[1]

        collector = SyslogCollector(make_ctx())
        collector.configure({"listen_udp": port, "bind": "127.0.0.1", "poll_seconds": 0.1})
        try:
            collector.collect()  # sobe o listener
            time.sleep(0.05)
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sender:
                sender.sendto(
                    b"<34>1 2026-01-01T00:00:00Z hostapp app 123 ID47 - udp msg",
                    ("127.0.0.1", port),
                )
            events: list[dict] = []
            for _ in range(40):
                events = list(collector.collect())
                if events:
                    break
                time.sleep(0.05)
            self.assertEqual(len(events), 1)
            self.assertEqual(events[0]["labels"]["transport"], "udp")
            self.assertEqual(events[0]["severity"], 8)
        finally:
            collector.stop()


class JournaldTests(unittest.TestCase):
    def test_json_file_mode(self) -> None:
        with TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            path = tmp_path / "journal.jsonl"
            entries = [
                {
                    "PRIORITY": "3",
                    "MESSAGE": "falha critica",
                    "_SYSTEMD_UNIT": "app.service",
                    "SYSLOG_IDENTIFIER": "app",
                    "_PID": "42",
                    "__REALTIME_TIMESTAMP": "1700000000000000",
                    "_HOSTNAME": "testhost",
                    "_TRANSPORT": "stdout",
                },
                "linha invalida",
            ]
            path.write_text(
                "\n".join(json.dumps(e) if isinstance(e, dict) else e for e in entries) + "\n",
                encoding="utf-8",
            )
            ctx = make_ctx(StateStore(tmp_path / "state.json"))
            collector = JournaldCollector(ctx)
            collector.configure(
                {
                    "path": str(path), "use_journalctl": False,
                    "read_from_end": False, "poll_seconds": 0.1,
                }
            )
            events = list(collector.collect())
            self.assertEqual(len(events), 2)
            first = events[0]
            self.assertEqual(first["module"], "journald")
            self.assertEqual(first["action"], "journal_entry")
            self.assertEqual(first["severity"], 7)
            self.assertEqual(first["process"]["name"], "app")
            self.assertEqual(first["process"]["pid"], 42)
            self.assertEqual(first["labels"]["unit"], "app.service")
            self.assertAlmostEqual(first["ts"], 1700000000.0, places=3)
            self.assertEqual(events[1]["severity"], 4)
            self.assertEqual(events[1]["labels"]["format"], "text")


class WindowsEventTests(unittest.TestCase):
    def test_channel_and_level_filtering(self) -> None:
        with TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            path = tmp_path / "channel.jsonl"
            records = [
                {
                    "channel": "security", "level": 2, "event_id": 4688,
                    "message": "processo criado", "provider": "kernel",
                    "user": "srv", "process": {"name": "cmd.exe", "pid": 100},
                    "ts": 1700000000.0,
                },
                {"channel": "security", "level": 4, "event_id": 4688, "message": "info"},
                {"channel": "system", "level": 2, "event_id": 7045, "message": "servico"},
            ]
            path.write_text(
                "\n".join(json.dumps(r) for r in records) + "\n", encoding="utf-8"
            )
            ctx = make_ctx(StateStore(tmp_path / "state.json"))
            collector = WindowsEventCollector(ctx)
            collector.configure(
                {
                    "channels": ["security"], "min_level": 3,
                    "sim_path": str(path), "read_from_end": False, "poll_seconds": 0.1,
                }
            )
            events = list(collector.collect())
            self.assertEqual(len(events), 1)
            event = events[0]
            self.assertEqual(event["action"], "process_start")
            self.assertEqual(event["severity"], 7)
            self.assertEqual(event["labels"]["channel"], "security")
            self.assertEqual(event["labels"]["event_id"], "4688")
            self.assertEqual(event["raw"]["text"], "processo criado")

    def test_event_id_filter(self) -> None:
        with TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            path = tmp_path / "channel.jsonl"
            path.write_text(
                json.dumps({"channel": "security", "level": 2, "event_id": 4625, "message": "falha"})
                + "\n",
                encoding="utf-8",
            )
            ctx = make_ctx(StateStore(tmp_path / "state.json"))
            collector = WindowsEventCollector(ctx)
            collector.configure(
                {
                    "channels": ["security"], "min_level": 3, "event_ids": [4624],
                    "sim_path": str(path), "read_from_end": False, "poll_seconds": 0.1,
                }
            )
            self.assertEqual(list(collector.collect()), [])


class EdrTests(unittest.TestCase):
    def test_simulated_mode(self) -> None:
        ctx = make_ctx()
        collector = EdrCollector(ctx)
        collector.configure(
            {"simulate": True, "signals": ["process", "network"], "rate": 3, "poll_seconds": 0.1}
        )
        events = list(collector.collect())
        self.assertEqual(len(events), 3)
        allowed = {"process_start", "process_stop", "network_connect"}
        self.assertTrue(all(e["action"] in allowed for e in events))
        self.assertTrue(all(e["labels"]["simulated"] == "true" for e in events))

    def test_simulated_default_pool_is_process(self) -> None:
        collector = EdrCollector(make_ctx())
        collector.configure({"simulate": True, "signals": [], "rate": 2, "poll_seconds": 0.1})
        events = list(collector.collect())
        self.assertEqual(len(events), 2)
        self.assertTrue(all(e["action"].startswith("process") for e in events))

    def test_no_signals_yields_nothing(self) -> None:
        collector = EdrCollector(make_ctx())
        collector.configure({"signals": [], "simulate": False, "poll_seconds": 0.1})
        self.assertEqual(list(collector.collect()), [])


class AvTests(unittest.TestCase):
    def test_file_events_and_status_provider(self) -> None:
        with TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            events_path = tmp_path / "events.jsonl"
            events_path.write_text(
                "\n".join(
                    json.dumps(r)
                    for r in [
                        {
                            "type": "detection", "threat": "amostra-teste",
                            "path": "/tmp/x.bin", "message": "detectado",
                        },
                        {"type": "desconhecido", "message": "ignorado"},
                    ]
                )
                + "\n",
                encoding="utf-8",
            )
            status_path = tmp_path / "status.json"
            status_path.write_text(
                json.dumps({"state": "active", "signature_age_hours": 24}), encoding="utf-8"
            )
            ctx = make_ctx(StateStore(tmp_path / "state.json"))
            collector = AvCollector(ctx)
            collector.configure(
                {
                    "provider": "file_events",
                    "events_path": str(events_path),
                    "status_path": str(status_path),
                    "read_from_end": False,
                    "status_interval_seconds": 10,
                    "poll_seconds": 0.1,
                }
            )
            events = list(collector.collect())
            actions = [e["action"] for e in events]
            self.assertIn("av_detection", actions)
            self.assertIn("av_status", actions)
            detection = next(e for e in events if e["action"] == "av_detection")
            self.assertEqual(detection["severity"], 8)
            self.assertEqual(detection["file"]["path"], "/tmp/x.bin")
            status = next(e for e in events if e["action"] == "av_status")
            self.assertEqual(status["status"]["state"], "active")
            self.assertEqual(status["labels"]["provider"], "file_events")

            second = list(collector.collect())
            self.assertEqual(second, [])

    def test_provider_none_yields_nothing(self) -> None:
        collector = AvCollector(make_ctx())
        collector.configure({"provider": "none", "poll_seconds": 0.1})
        self.assertEqual(list(collector.collect()), [])

    def test_unknown_provider_falls_back_to_none(self) -> None:
        collector = AvCollector(make_ctx())
        collector.configure({"provider": "marca_x", "poll_seconds": 0.1})
        self.assertEqual(list(collector.collect()), [])
        self.assertIn("counters", collector.health())


class InventoryTests(unittest.TestCase):
    def test_snapshot_structure(self) -> None:
        if not Path("/proc").is_dir():
            self.skipTest("/proc ausente neste sistema")
        collector = InventoryCollector(make_ctx())
        collector.configure({"interval_seconds": 60, "poll_seconds": 5})
        events = list(collector.collect())
        self.assertEqual(len(events), 1)
        event = events[0]
        self.assertEqual(event["action"], "inventory_snapshot")
        data = event["inventory"]
        for key in ("collected_at", "fingerprint", "host", "hardware", "software", "services", "ports"):
            self.assertIn(key, data)
        self.assertIn("cpu_count", data["hardware"])
        self.assertIsInstance(data["ports"], list)
        self.assertIsInstance(data["services"], list)

    def test_interval_prevents_repeat(self) -> None:
        if not Path("/proc").is_dir():
            self.skipTest("/proc ausente neste sistema")
        collector = InventoryCollector(make_ctx())
        collector.configure({"interval_seconds": 3600, "poll_seconds": 5})
        first = list(collector.collect())
        self.assertEqual(len(first), 1)
        self.assertEqual(list(collector.collect()), [])


class SimulatedAndRegistryTests(unittest.TestCase):
    def test_simulated_collector(self) -> None:
        collector = SimulatedCollector(make_ctx())
        collector.configure({"actions": ["process_start", "network_connect"], "rate": 5, "poll_seconds": 0.1})
        events = list(collector.collect())
        self.assertEqual(len(events), 5)
        self.assertEqual(events[0]["labels"]["collector"], "simulated")
        self.assertTrue(all(e["module"] in ("edr.process", "edr.network") for e in events))

    def test_registry_create_and_errors(self) -> None:
        for name in ("files", "syslog", "winevent", "journald", "edr", "av", "inventory", "simulated"):
            self.assertIn(name, REGISTRY)
            collector = create_collector(name, make_ctx())
            self.assertTrue(hasattr(collector, "collect"))
        with self.assertRaises(UnknownCollectorError):
            create_collector("inexistente", make_ctx())

    def test_registry_describe(self) -> None:
        described = describe()
        self.assertIn("edr", described)
        self.assertIn("process", described["edr"])
        self.assertIn("av_status", described["av"])
        self.assertIn("log_file", described["files"])

    def test_decode_proc_net_address(self) -> None:
        self.assertEqual(decode_proc_net_address("0100007F:1F90"), ("127.0.0.1", 8080))
        ip, port = decode_proc_net_address("00000000:0016")
        self.assertEqual(port, 22)
        self.assertEqual(ip, "0.0.0.0")


if __name__ == "__main__":
    unittest.main()