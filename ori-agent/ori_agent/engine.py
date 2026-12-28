"""Núcleo do ORI AGENT: ciclo de vida, orquestração, isolamento de módulos e rollback."""

from __future__ import annotations

import gzip
import json
import os
import platform
import socket
import threading
import time
from pathlib import Path
from typing import Any

from .audit import AuditLog
from .collectors import CollectorContext, create_collector
from .config import Config, StateStore
from .correlate import CorrelationEngine
from .crypto import new_id, sha256_hex, verify_object
from .ecs import build_event, validate_event
from .metrics import Metrics, register_default_providers
from .policy import DEFAULT_BODY, PolicyError, PolicyManager, validate_body, verify_policy
from .queue import Batcher, DurableQueue, read_batch_events
from .selfprotect import (
    IntegrityError,
    acquire_singleton,
    check_clock_skew,
    check_permissions,
    verify_manifest,
)
from .transport import Transport, TransportError, backoff_delay
from .version import AGENT_VERSION

GZIP_LEVEL = 6
STATE_SAVE_INTERVAL = 2.0
PASSTHROUGH_KEYS = ("inventory", "status")


def _local_ip() -> list[str]:
    ips: list[str] = []
    try:
        for info in socket.getaddrinfo(socket.gethostname(), None, proto=socket.IPPROTO_TCP):
            addr = info[4][0]
            if addr and addr not in ips:
                ips.append(addr)
    except OSError:
        pass
    return ips[:8]


def detect_host_profile() -> dict[str, Any]:
    return {
        "name": socket.gethostname(),
        "os": "linux" if os.name == "posix" else ("windows" if os.name == "nt" else os.name),
        "os_version": platform.release(),
        "ip": _local_ip(),
    }


class AgentEngine:
    """Orquestra fila, transporte, política, coletores e correlação."""

    def __init__(
        self,
        config: Config,
        *,
        metrics: Metrics | None = None,
        audit: AuditLog | None = None,
        queue: DurableQueue | None = None,
        transport: Transport | None = None,
        state: StateStore | None = None,
    ) -> None:
        self.config = config
        self.metrics = metrics or Metrics()
        register_default_providers(self.metrics, str(config.data_dir))
        self.audit = audit or AuditLog(config.audit_path)
        self.state = state or StateStore(config.state_path)
        self.queue: DurableQueue | None = queue
        self.transport = transport or Transport(config, metrics=self.metrics, audit=self.audit)
        self.correlator = CorrelationEngine()
        self.policy = PolicyManager(
            config.policy_dir, config.tenant_id, config.policy_keys, audit=self.audit
        )
        self.host_profile = detect_host_profile()

        self._lock = threading.RLock()
        self._stop = threading.Event()
        self._started = False
        self._stopping = False
        self._lock_fd: int | None = None
        self._threads: list[threading.Thread] = []

        self._collectors: dict[str, Any] = {}
        self._collector_cfgs: dict[str, str] = {}
        self._collector_threads: dict[str, threading.Thread] = {}
        self._paused_modules: set[str] = set()
        self._batcher: Batcher | None = None
        self._transport_cfg: dict[str, Any] = {}
        self._allowed_actions: set[str] = set(DEFAULT_BODY["actions"]["allow"])
        self.quiet_mode = False
        self._last_state_save = 0.0
        self._last_skew_audit = 0.0

        self.metrics.set("agent_version", AGENT_VERSION)
        self.metrics.register_provider("queue", lambda: self.queue.stats() if self.queue else {})
        self.metrics.register_provider("modules", self._modules_health)
        self.metrics.register_provider("policy_version", lambda: self.policy.version)

    # ============================================================== ciclo de vida
    def setup(self) -> None:
        """Prepara diretórios, trava de instância, fila, política inicial e coletores."""
        self.config.ensure_dirs()
        if self._lock_fd is None:
            self._lock_fd = acquire_singleton(self.config.data_dir / "agent.lock")

        for warning in check_permissions(self.config.data_dir):
            self.audit.record("selfprotect", "permissions", str(self.config.data_dir), f"warn:{warning}")

        manifest_path = self.config.get("integrity_manifest")
        if manifest_path:
            manifest = json.loads(Path(manifest_path).read_text(encoding="utf-8"))
            root = manifest.get("root") or str(Path(__file__).resolve().parent.parent)
            problems = verify_manifest(root, manifest)
            if problems:
                self.audit.record("selfprotect", "integrity", str(root), "failed", {"problems": problems[:10]})
                raise IntegrityError("integridade violada: " + "; ".join(problems[:5]))

        if self.queue is None:
            self.queue = DurableQueue(
                self.config.queue_path,
                max_bytes=int(self.config.get("max_queue_mb", 500)) * 1024 * 1024,
                min_free_mb=int(self.config.get("min_free_mb", 200)),
            )

        self._apply_policy_body(json.loads(json.dumps(DEFAULT_BODY)))
        self._reload_policy()

    def start(self) -> None:
        with self._lock:
            if self._started:
                return
            self._stopping = False
            self.setup()
            self._stop.clear()
            self._threads = [
                threading.Thread(target=self._flush_loop, daemon=True, name="ori-flush"),
                threading.Thread(target=self._sender_loop, daemon=True, name="ori-sender"),
                threading.Thread(target=self._heartbeat_loop, daemon=True, name="ori-heartbeat"),
                threading.Thread(target=self._policy_loop, daemon=True, name="ori-policy"),
            ]
            for thread in self._threads:
                thread.start()
            self._started = True
            self.audit.record(
                "engine", "start", self.config.host_id, "ok",
                {"version": AGENT_VERSION, "policy_version": self.policy.version},
            )

    def run_forever(self, duration: float | None = None) -> None:
        self.start()
        deadline = time.time() + float(duration) if duration else None
        try:
            while not self._stop.is_set():
                if deadline is not None and time.time() >= deadline:
                    break
                self._stop.wait(0.5)
        except KeyboardInterrupt:
            pass
        finally:
            self.stop()

    def stop(self) -> None:
        if self._stopping:
            return
        self._stopping = True
        self._stop.set()
        with self._lock:
            for collector in list(self._collectors.values()):
                try:
                    collector.stop()
                except Exception:
                    pass
        for thread in list(self._collector_threads.values()):
            thread.join(timeout=3)
        for thread in self._threads:
            thread.join(timeout=3)
        try:
            if self._batcher is not None:
                self._batcher.maybe_flush(force=True)
        except Exception:
            pass
        try:
            self.state.save()
        except Exception:
            pass
        try:
            if self.queue is not None:
                self.queue.close()
        except Exception:
            pass
        with self._lock:
            self._collectors.clear()
            self._collector_threads.clear()
        if self._lock_fd is not None:
            try:
                os.close(self._lock_fd)
            except OSError:
                pass
            self._lock_fd = None
        self._started = False
        self.audit.record("engine", "stop", self.config.host_id, "ok")

    # ================================================================= política
    def _reload_policy(self) -> bool:
        """Carrega política local assinada e aplica com rollback automático."""
        try:
            version, body, previous = self.policy.load_and_apply()
        except PolicyError as exc:
            self.audit.record("policy", "apply", "local", f"rejected:{exc}")
            self.metrics.inc("policy_rejected_total")
            return False

        if version == previous[0] and body == previous[1]:
            return True

        try:
            self._apply_policy_body(body)
        except Exception as exc:
            self.audit.record(
                "engine", "policy_apply_error", f"v{version}", f"error:{type(exc).__name__}"
            )
            self.policy.rollback(previous)
            try:
                self._apply_policy_body(previous[1])
            except Exception:
                pass
            self.metrics.inc("policy_rollback_total")
            return False

        self.metrics.set("policy_version", version)
        self.audit.record("policy", "activate", f"v{version}", "ok")
        return True

    def _apply_policy_body(self, body: dict[str, Any]) -> None:
        # Validação primeiro: corpo inválido levanta PolicyError antes de
        # qualquer mutação. O chamador (_reload_policy) faz o rollback.
        validate_body(body)

        queue_cfg = body.get("queue") or {}
        if self.queue is not None:
            self.queue.max_bytes = int(queue_cfg.get("max_queue_mb", 500)) * 1024 * 1024
            self.queue.min_free_mb = int(queue_cfg.get("min_free_mb", 200))

        old = self._batcher
        if old is not None:
            old.maybe_flush(force=True)
        self._batcher = Batcher(
            batch_bytes=int(queue_cfg.get("batch_bytes", 524288)),
            batch_events=int(queue_cfg.get("batch_events", 500)),
            flush_seconds=float(queue_cfg.get("flush_seconds", 5)),
            on_flush=self._on_flush,
        )

        correlation = body.get("correlation") or {}
        self.correlator.configure(
            correlation.get("rules") or [], enabled=bool(correlation.get("enabled"))
        )

        self._allowed_actions = set((body.get("actions") or {}).get("allow") or [])
        self._transport_cfg = dict(body.get("transport") or {})
        self.quiet_mode = bool(body.get("quiet_mode", False))
        self.metrics.set("quiet_mode", 1 if self.quiet_mode else 0)

        with self._lock:
            self._sync_collectors(body)

    def _make_ctx(self) -> CollectorContext:
        return CollectorContext(
            tenant_id=self.config.tenant_id,
            host_id=self.config.host_id,
            host_profile=dict(self.host_profile),
            policy_version=self.policy.version,
            state=self.state,
        )

    def _sync_collectors(self, body: dict[str, Any]) -> None:
        modules = body.get("modules") or {}
        desired = {name: cfg for name, cfg in modules.items() if (cfg or {}).get("enabled")}

        for name in list(self._collectors):
            cfg = desired.get(name)
            if cfg is None or json.dumps(cfg, sort_keys=True) != self._collector_cfgs.get(name):
                self._stop_collector(name)

        for name, cfg in desired.items():
            if name in self._collectors:
                continue
            try:
                collector = create_collector(name, self._make_ctx())
                collector.configure(cfg)
            except Exception as exc:
                self.audit.record("engine", "module_start_error", name, f"error:{type(exc).__name__}")
                self.metrics.inc("module_errors_total", module=name)
                continue
            self._collectors[name] = collector
            self._collector_cfgs[name] = json.dumps(cfg, sort_keys=True)
            thread = threading.Thread(
                target=self._collector_loop, args=(name, collector),
                daemon=True, name=f"ori-collector-{name}",
            )
            self._collector_threads[name] = thread
            thread.start()
            self.audit.record("engine", "module_start", name, "ok")

    def _stop_collector(self, name: str) -> None:
        collector = self._collectors.pop(name, None)
        self._collector_cfgs.pop(name, None)
        self._paused_modules.discard(name)
        if collector is not None:
            try:
                collector.stop()
            except Exception:
                pass
            self.audit.record("engine", "module_stop", name, "ok")
        thread = self._collector_threads.pop(name, None)
        if thread is not None:
            thread.join(timeout=3)

    # =========================================================== emissão de eventos
    def emit_body(self, body: dict[str, Any]) -> dict[str, Any]:
        """Completa o envelope ORI-ECS, correlaciona e enfileira."""
        if self._batcher is None or self.queue is None:
            raise RuntimeError("engine não inicializado: chame setup() ou start()")

        with self._lock:
            seq = self.state.next_seq()
            event = build_event(
                tenant_id=self.config.tenant_id,
                host_id=self.config.host_id,
                seq=seq,
                category=str(body.get("category", "log")),
                module=str(body.get("module", "unknown")),
                action=str(body.get("action", "event")),
                severity=int(body.get("severity", 4)),
                source=str(body.get("source", "local")),
                outcome=str(body.get("outcome", "success")),
                ts=body.get("ts"),
                host=body.get("host") or dict(self.host_profile),
                user=body.get("user"),
                process=body.get("process"),
                file=body.get("file"),
                network=body.get("network"),
                mitre=body.get("mitre"),
                raw=body.get("raw"),
                labels=body.get("labels"),
                policy_version=self.policy.version,
                correlation=body.get("correlation"),
            )
            for key in PASSTHROUGH_KEYS:
                if key in body:
                    event[key] = body[key]
            validate_event(event)

        self.metrics.inc("events_collected_total", module=event["module"])
        signals = self.correlator.process(event)

        self._enqueue_event(event)
        for signal in signals:
            self._enqueue_event(self._signal_to_event(signal))
            self.metrics.inc("signals_total")
        return event

    def _signal_to_event(self, signal: dict[str, Any]) -> dict[str, Any]:
        with self._lock:
            seq = self.state.next_seq()
        event = build_event(
            tenant_id=self.config.tenant_id,
            host_id=self.config.host_id,
            seq=seq,
            category="xdr",
            module="correlate",
            action=str(signal.get("action", "signal_raised")),
            severity=int(signal.get("severity", 5)),
            source="local_correlation",
            ts=signal.get("ts"),
            host=dict(self.host_profile),
            mitre=signal.get("mitre") or {},
            labels={"collector": "correlate", "rule_id": str(signal.get("rule_id"))},
            policy_version=self.policy.version,
            correlation={
                "rule_id": signal.get("rule_id"),
                "rule_version": signal.get("rule_version"),
                "name": signal.get("name"),
                "group_key": signal.get("group_key"),
                "matched_event_ids": signal.get("matched_event_ids"),
                "trigger_event_id": signal.get("trigger_event_id"),
            },
        )
        validate_event(event)
        return event

    def _enqueue_event(self, event: dict[str, Any]) -> None:
        assert self._batcher is not None
        self._batcher.add(event)
        self._batcher.maybe_flush()

    def _on_flush(self, payload: bytes, n_events: int) -> None:
        if self.queue is None:
            return
        self.queue.enqueue(payload, n_events)
        self.metrics.inc("events_enqueued_total", n_events)

    # ================================================================= coletores
    def _collector_loop(self, name: str, collector: Any) -> None:
        attempt = 0
        while not self._stop.is_set() and not collector.should_stop:
            if name in self._paused_modules:
                self._stop.wait(0.5)
                continue
            started = time.time()
            try:
                count = 0
                for body in collector.collect():
                    if self._stop.is_set():
                        break
                    self.emit_body(body)
                    count += 1
                    if count % 500 == 0:
                        time.sleep(0)
                self.metrics.set("module_up", 1, module=name)
                attempt = 0
            except Exception as exc:
                attempt += 1
                self.metrics.set("module_up", 0, module=name)
                self.metrics.inc("module_errors_total", module=name)
                try:
                    collector.record_error(f"{type(exc).__name__}: {exc}")
                except Exception:
                    pass
                self.audit.record(
                    "engine", "module_error", name, "error",
                    {"error": f"{type(exc).__name__}: {exc}"[:500], "attempt": attempt},
                )
                delay = min(30.0, max(0.5, collector.poll_interval()) * (2 ** min(attempt, 5)))
                self._stop.wait(delay)
                continue

            self._maybe_save_state()
            wait = max(0.0, collector.poll_interval() - (time.time() - started))
            self._stop.wait(wait)

    def _maybe_save_state(self) -> None:
        now = time.time()
        if now - self._last_state_save < STATE_SAVE_INTERVAL:
            return
        self._last_state_save = now
        skew = check_clock_skew(self.state.get("last_seen_ts"), now)
        if skew > 0:
            self.metrics.set("clock_skew_seconds", skew)
            if now - self._last_skew_audit > 300:
                self._last_skew_audit = now
                self.audit.record("selfprotect", "clock_skew", self.config.host_id, f"skew:{skew}")
        self.state.set("last_seen_ts", now)
        try:
            self.state.save()
        except OSError:
            self.metrics.inc("state_save_errors_total")

    def _modules_health(self) -> dict[str, Any]:
        with self._lock:
            return {
                name: {
                    "enabled": True,
                    "paused": name in self._paused_modules,
                    "health": collector.health(),
                }
                for name, collector in self._collectors.items()
            }

    # ==================================================================== envio
    def _flush_loop(self) -> None:
        while not self._stop.is_set():
            try:
                if self._batcher is not None:
                    self._batcher.maybe_flush()
            except Exception:
                self.metrics.inc("flush_errors_total")
            self._stop.wait(0.5)

    def _backoff_params(self) -> tuple[float, float]:
        base = float(self._transport_cfg.get("backoff_base", 2) or 2)
        cap = float(self._transport_cfg.get("backoff_max", 300) or 300)
        return base, cap

    def _sender_loop(self) -> None:
        while not self._stop.is_set():
            try:
                self._send_once()
            except Exception as exc:
                self.metrics.inc("send_failures_total")
                self.metrics.set("last_send_error", f"{type(exc).__name__}: {exc}"[:300])
            self._stop.wait(1.0)

    def _send_once(self) -> int:
        if self.queue is None:
            return 0
        batches = self.queue.take(limit=4)
        for batch in batches:
            if self._stop.is_set():
                break
            base, cap = self._backoff_params()
            try:
                result = self.transport.send_batch(
                    batch["body"], batch_id=new_id(), n_events=batch["n_events"]
                )
            except TransportError as exc:
                self.metrics.inc("send_failures_total")
                self.metrics.set("last_send_error", str(exc)[:300])
                self._retry_batch(batch, backoff_delay(int(batch["attempts"]) + 1, base, cap), "transport")
                continue

            status = int(result.get("status", 0))
            if status in (200, 201, 202):
                self.queue.ack(batch["id"])
                accepted = int(result.get("accepted") or 0) or int(batch["n_events"])
                self.metrics.inc("events_sent_total", accepted)
                self.metrics.inc("batches_sent_total")
                self.metrics.set("last_ack_ts", time.time())
            elif status == 413:
                if not self._split_batch(batch):
                    self._retry_batch(
                        batch, backoff_delay(int(batch["attempts"]) + 1, max(base, 10), cap), "http_413"
                    )
            elif status in (400, 401, 403, 404, 422):
                self.audit.record("transport", "ingest", f"batch:{batch['id']}", f"http_{status}")
                self._retry_batch(
                    batch, backoff_delay(int(batch["attempts"]) + 1, max(base, 10), cap), f"http_{status}"
                )
            else:
                delay = backoff_delay(int(batch["attempts"]) + 1, base, cap)
                payload = result.get("payload")
                if isinstance(payload, dict):
                    retry_after = payload.get("retry_after")
                    if isinstance(retry_after, (int, float)):
                        delay = max(delay, float(retry_after))
                self._retry_batch(batch, delay, f"http_{status}")
        return len(batches)

    def _retry_batch(self, batch: dict[str, Any], delay: float, reason: str) -> None:
        if self.queue is None:
            return
        outcome = self.queue.retry(batch["id"], delay)
        if outcome == "dead":
            self.audit.record("queue", "dead_letter", f"batch:{batch['id']}", reason)

    def _split_batch(self, batch: dict[str, Any]) -> bool:
        """Lote grande demais: divide em dois e reenfileira. Retorna False se indivisível."""
        if self.queue is None:
            return False
        try:
            events = list(read_batch_events(batch["body"]))
        except Exception:
            return False
        if len(events) <= 1:
            return False
        mid = len(events) // 2
        for chunk in (events[:mid], events[mid:]):
            payload = (
                b"\n".join(
                    json.dumps(event, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
                    for event in chunk
                )
                + b"\n"
            )
            self.queue.enqueue(gzip.compress(payload, GZIP_LEVEL), len(chunk))
        self.queue.ack(batch["id"])
        self.metrics.inc("batch_splits_total")
        return True

    # ================================================================ heartbeat
    def _heartbeat_payload(self) -> dict[str, Any]:
        stats = self.queue.stats() if self.queue is not None else {}
        return {
            "tenant_id": self.config.tenant_id,
            "host_id": self.config.host_id,
            "agent_version": AGENT_VERSION,
            "policy_version": self.policy.version,
            "ts": time.time(),
            "seq": int(self.state.get("seq", 0)),
            "queue": stats,
            "modules": self._modules_health(),
            "metrics": self.metrics.snapshot(),
        }

    def _heartbeat_loop(self) -> None:
        while not self._stop.is_set():
            interval = float(self._transport_cfg.get("heartbeat_seconds", 60) or 60)
            try:
                self._heartbeat_once()
            except Exception:
                self.metrics.inc("heartbeat_errors_total")
            self._stop.wait(interval)

    def _heartbeat_once(self) -> dict[str, Any]:
        try:
            result = self.transport.heartbeat(self._heartbeat_payload())
        except TransportError:
            self.metrics.inc("heartbeat_errors_total")
            return {}
        status = int(result.get("status", 0))
        if status != 200:
            self.metrics.inc("heartbeat_errors_total")
            return result
        self.metrics.inc("heartbeat_ok_total")
        self.metrics.set("last_heartbeat_ts", time.time())
        response = result.get("payload")
        if isinstance(response, dict):
            if int(response.get("policy_version") or 0) > self.policy.version:
                self._fetch_policy_once()
            if response.get("update_available"):
                self._check_update(str(response.get("channel") or "stable"))
        return result

    # ================================================================= política remota
    def _policy_loop(self) -> None:
        while not self._stop.is_set():
            try:
                self._fetch_policy_once()
            except Exception:
                self.metrics.inc("policy_poll_errors_total")
            interval = float(self.config.get("policy_poll_seconds", 60) or 60)
            self._stop.wait(interval)

    def _fetch_policy_once(self) -> bool:
        """Busca políticas no servidor, verifica assinatura e grava por escopo."""
        try:
            result = self.transport.fetch_policy(self.config.host_id)
        except TransportError:
            self.metrics.inc("policy_fetch_errors_total")
            return False
        if int(result.get("status", 0)) != 200:
            return False
        payload = result.get("payload")
        if not isinstance(payload, dict):
            return False

        docs: list[dict[str, Any]] = []
        if isinstance(payload.get("policies"), list):
            docs = [d for d in payload["policies"] if isinstance(d, dict)]
        elif isinstance(payload.get("policy"), dict):
            docs = [payload["policy"]]
        if not docs:
            return False

        changed = False
        for doc in docs:
            try:
                verify_policy(doc, self.policy.keys, tenant_id=self.config.tenant_id)
            except PolicyError as exc:
                self.audit.record("policy", "receive", "server", f"rejected:{exc}")
                self.metrics.inc("policy_rejected_total")
                continue
            scope_type = doc["scope"]["type"]
            target = self.config.policy_dir / f"{scope_type}.json"
            tmp = target.with_suffix(".tmp")
            tmp.write_text(json.dumps(doc, ensure_ascii=False), encoding="utf-8")
            tmp.replace(target)
            changed = True

        if changed:
            return self._reload_policy()
        return False

    # ============================================================ atualização assinada
    def _check_update(self, channel: str = "stable") -> dict[str, Any] | None:
        """Baixa e prepara (staging) atualização verificada. A ativação é do instalador."""
        try:
            result = self.transport.fetch_update_manifest(channel)
        except TransportError:
            self.metrics.inc("update_check_errors_total")
            return None
        if int(result.get("status", 0)) != 200:
            return None
        payload = result.get("payload")
        if not isinstance(payload, dict):
            return None
        manifest = payload.get("manifest")
        if not isinstance(manifest, dict):
            return None

        key_id = str((manifest.get("signature") or {}).get("key_id") or "")
        key = self.policy.keys.get(key_id)
        version = str(manifest.get("version") or "0")
        if key is None or not verify_object(key, manifest):
            self.audit.record("update", "verify", version, "rejected_signature")
            self.metrics.inc("update_rejected_total")
            return None

        url = str(manifest.get("url") or "")
        expected = str(manifest.get("sha256") or "")
        if not url or not expected:
            return None
        try:
            data = self.transport.download(url)
        except TransportError:
            self.metrics.inc("update_download_errors_total")
            return None
        if sha256_hex(data) != expected:
            self.audit.record("update", "verify", version, "rejected_hash")
            self.metrics.inc("update_rejected_total")
            return None

        staging = self.config.data_dir / "update"
        staging.mkdir(parents=True, exist_ok=True)
        target = staging / f"ori-agent-{version}.tar.gz"
        target.write_bytes(data)
        os.chmod(target, 0o600)
        (staging / "manifest.json").write_text(
            json.dumps(manifest, ensure_ascii=False, indent=2), encoding="utf-8"
        )
        self.audit.record("update", "stage", version, "ok", {"sha256": expected})
        self.metrics.inc("update_staged_total")
        return manifest

    # ======================================================= ações permitidas (sem shell)
    def execute_action(self, action: str, target: str | None = None) -> dict[str, Any]:
        """Conjunto fechado de ações. Sempre auditado. Nunca executa comando."""
        action = str(action)
        if action not in self._allowed_actions:
            self.audit.record("action", action, str(target), "denied")
            return {"ok": False, "error": "ação não permitida pela política"}

        if action in ("pause_module", "resume_module"):
            name = str(target or "")
            if name not in self._collectors:
                self.audit.record("action", action, name, "not_found")
                return {"ok": False, "error": "módulo não ativo"}
            if action == "pause_module":
                self._paused_modules.add(name)
            else:
                self._paused_modules.discard(name)
            self.audit.record("action", action, name, "ok")
            return {"ok": True, "module": name, "paused": name in self._paused_modules}

        if action == "set_verbosity":
            level = str(target or "")
            if level not in ("error", "info", "debug"):
                self.audit.record("action", action, level, "invalid")
                return {"ok": False, "error": "nível inválido"}
            self.config.set("log_level", level)
            self.audit.record("action", action, level, "ok")
            return {"ok": True, "log_level": level}

        if action == "flush_queue":
            if self._batcher is not None:
                self._batcher.maybe_flush(force=True)
            self.audit.record("action", action, "queue", "ok")
            return {"ok": True, "queue": self.queue.stats() if self.queue else {}}

        if action == "collect_diagnostics":
            diagnostics = {
                "version": AGENT_VERSION,
                "host_id": self.config.host_id,
                "tenant_id": self.config.tenant_id,
                "policy_version": self.policy.version,
                "policy_digest": sha256_hex(json.dumps(self.policy.body, sort_keys=True).encode()),
                "queue": self.queue.stats() if self.queue else {},
                "modules": self._modules_health(),
                "metrics": self.metrics.snapshot(),
                "audit": {"ok": True},
            }
            ok, lines, error = self.audit.verify()
            diagnostics["audit"] = {"ok": ok, "lines": lines, "error": error}
            path = self.config.data_dir / "diagnostics.json"
            path.write_text(json.dumps(diagnostics, ensure_ascii=False, indent=2), encoding="utf-8")
            os.chmod(path, 0o600)
            self.audit.record("action", action, str(path), "ok")
            return {"ok": True, "path": str(path)}

        self.audit.record("action", action, str(target), "denied")
        return {"ok": False, "error": "ação não suportada"}