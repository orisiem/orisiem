"""Testes da fila durável (SQLite WAL), limites, descarte contabilizado e lote."""

from __future__ import annotations

import gzip
import json
import time
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from ori_agent.queue import MAX_ATTEMPTS, Batcher, DurableQueue, read_batch_events


def payload(n_events: int) -> bytes:
    lines = [json.dumps({"seq": i}) for i in range(n_events)]
    return gzip.compress(("\n".join(lines) + "\n").encode("utf-8"))


class DurableQueueTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.path = Path(self._tmp.name) / "queue.sqlite3"
        self.queue = DurableQueue(self.path)
        self.addCleanup(self._close)

    def _close(self) -> None:
        try:
            self.queue.close()
        except Exception:
            pass

    def test_enqueue_take_ack_and_stats(self) -> None:
        batch_id = self.queue.enqueue(payload(2), 2)
        stats = self.queue.stats()
        self.assertEqual(stats["depth_batches"], 1)
        self.assertEqual(stats["depth_events"], 2)
        self.assertGreater(stats["depth_bytes"], 0)

        batches = self.queue.take(1)
        self.assertEqual(len(batches), 1)
        self.assertEqual(batches[0]["id"], batch_id)
        events = list(read_batch_events(batches[0]["body"]))
        self.assertEqual(events, [{"seq": 0}, {"seq": 1}])

        self.queue.ack(batch_id)
        stats = self.queue.stats()
        self.assertEqual(stats["depth_batches"], 0)
        self.assertEqual(stats["acked_batches_total"], 1)

    def test_retry_sets_backoff_and_take_respects_it(self) -> None:
        batch_id = self.queue.enqueue(payload(1), 1)
        self.assertEqual(self.queue.retry(batch_id, 60.0), "retry")
        self.assertEqual(self.queue.take(5), [])
        later = self.queue.take(5, now=time.time() + 120)
        self.assertEqual(len(later), 1)
        self.assertEqual(later[0]["attempts"], 1)

    def test_release_returns_batch_immediately(self) -> None:
        self.queue.enqueue(payload(1), 1)
        batch = self.queue.take(1)[0]
        self.queue.retry(batch["id"], 600.0)
        self.queue.release(batch["id"])
        self.assertEqual(len(self.queue.take(1)), 1)

    def test_retry_until_dead_letter_and_purge(self) -> None:
        batch_id = self.queue.enqueue(payload(2), 2)
        for _ in range(MAX_ATTEMPTS - 1):
            self.assertEqual(self.queue.retry(batch_id, 0.0), "retry")
        self.assertEqual(self.queue.retry(batch_id, 0.0), "dead")
        stats = self.queue.stats()
        self.assertEqual(stats["dead_batches"], 1)
        self.assertEqual(stats["dead_events"], 2)
        self.assertEqual(stats["dead_letter_events_total"], 2)
        self.assertEqual(self.queue.take(5), [])
        self.assertEqual(self.queue.purge_dead(), 1)
        self.assertEqual(self.queue.stats()["dead_batches"], 0)

    def test_limits_drop_oldest_and_count(self) -> None:
        limited = DurableQueue(self.path.parent / "limited.sqlite3", max_bytes=300, min_free_mb=0)
        self.addCleanup(limited.close)
        body = b"x" * 200
        limited.enqueue(body, 1)
        limited.enqueue(body, 1)
        stats = limited.stats()
        self.assertEqual(stats["depth_batches"], 1)
        self.assertEqual(stats["depth_events"], 1)
        self.assertEqual(stats["dropped_events_total"], 1)

    def test_persistence_across_reopen(self) -> None:
        self.queue.enqueue(payload(3), 3)
        self.queue.close()
        reopened = DurableQueue(self.path)
        try:
            stats = reopened.stats()
            self.assertEqual(stats["depth_events"], 3)
            self.assertEqual(len(reopened.take(1)), 1)
        finally:
            reopened.close()

    def test_empty_queue_stats(self) -> None:
        stats = self.queue.stats()
        self.assertEqual(stats["depth_batches"], 0)
        self.assertEqual(stats["oldest_age_seconds"], 0.0)
        self.assertEqual(self.queue.take(5), [])


class BatcherTests(unittest.TestCase):
    def test_flush_by_events_and_force(self) -> None:
        flushed: list[tuple[bytes, int]] = []
        batcher = Batcher(
            batch_bytes=100000, batch_events=2, flush_seconds=300,
            on_flush=lambda body, n: flushed.append((body, n)),
        )
        self.assertFalse(batcher.add({"a": 1}))
        self.assertTrue(batcher.add({"a": 2}))
        self.assertTrue(batcher.maybe_flush())
        self.assertEqual(flushed[0][1], 2)
        events = list(read_batch_events(flushed[0][0]))
        self.assertEqual([e["a"] for e in events], [1, 2])
        self.assertFalse(batcher.maybe_flush())

    def test_flush_by_size(self) -> None:
        flushed: list[tuple[bytes, int]] = []
        batcher = Batcher(
            batch_bytes=50, batch_events=1000, flush_seconds=300,
            on_flush=lambda body, n: flushed.append((body, n)),
        )
        self.assertTrue(batcher.add({"data": "x" * 100}))
        self.assertTrue(batcher.maybe_flush())
        self.assertEqual(flushed[0][1], 1)

    def test_flush_by_time(self) -> None:
        flushed: list[tuple[bytes, int]] = []
        batcher = Batcher(
            batch_bytes=10 ** 6, batch_events=1000, flush_seconds=0.02,
            on_flush=lambda body, n: flushed.append((body, n)),
        )
        batcher.add({"a": 1})
        time.sleep(0.05)
        self.assertTrue(batcher.maybe_flush())
        self.assertEqual(len(flushed), 1)
        self.assertEqual(batcher.pending(), 0)

    def test_force_flush_ignores_thresholds(self) -> None:
        flushed: list[tuple[bytes, int]] = []
        batcher = Batcher(
            batch_bytes=10 ** 6, batch_events=1000, flush_seconds=300,
            on_flush=lambda body, n: flushed.append((body, n)),
        )
        batcher.add({"a": 1})
        self.assertFalse(batcher.maybe_flush())
        self.assertTrue(batcher.maybe_flush(force=True))
        self.assertEqual(len(flushed), 1)


if __name__ == "__main__":
    unittest.main()