"""Exportação assíncrona: fila de jobs com status, token e expiração."""
from __future__ import annotations

import hashlib
import secrets
import threading
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Callable, Dict, List, Optional

from .audit import AuditSink, make_event
from .config import ExportPolicy
from .models import ExportError, EXTENSIONS, MIME

PENDING = "queued"
RUNNING = "running"
DONE = "done"
FAILED = "failed"


def _iso(epoch: Optional[float]) -> Optional[str]:
    if not epoch:
        return None
    return datetime.fromtimestamp(epoch, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


@dataclass
class Job:
    job_id: str
    export_id: str
    tenant_id: str
    actor_id: str
    actor_role: str
    context: str
    fmt: str
    filename: str
    status: str = PENDING
    rows_total: int = 0
    rows_done: int = 0
    token: str = ""
    created_at: float = field(default_factory=time.time)
    started_at: Optional[float] = None
    finished_at: Optional[float] = None
    expires_at: Optional[float] = None
    size_bytes: int = 0
    content_sha256: str = ""
    content: Optional[bytes] = None
    error: Optional[str] = None

    def as_dict(self) -> Dict[str, object]:
        return {
            "job_id": self.job_id,
            "export_id": self.export_id,
            "context": self.context,
            "format": self.fmt,
            "filename": self.filename,
            "status": self.status,
            "rows_total": self.rows_total,
            "rows_done": self.rows_done,
            "created_at": _iso(self.created_at),
            "started_at": _iso(self.started_at),
            "finished_at": _iso(self.finished_at),
            "expires_at": _iso(self.expires_at),
            "size_bytes": self.size_bytes,
            "content_sha256": self.content_sha256,
            "error": self.error,
        }


class JobStore:
    def __init__(self, policy: Optional[ExportPolicy] = None):
        self.policy = policy or ExportPolicy()
        self._jobs: Dict[str, Job] = {}
        self._lock = threading.RLock()

    def new_job(self, **fields) -> Job:
        job = Job(**fields)
        if not job.token:
            job.token = secrets.token_urlsafe(24)
        self.save(job)
        return job

    def save(self, job: Job) -> None:
        with self._lock:
            self._jobs[job.job_id] = job

    def get(self, job_id: str) -> Optional[Job]:
        with self._lock:
            return self._jobs.get(job_id)

    def list_by_tenant(self, tenant_id: str) -> List[Job]:
        with self._lock:
            return sorted(
                (job for job in self._jobs.values() if job.tenant_id == tenant_id),
                key=lambda job: job.created_at,
                reverse=True,
            )

    def purge_expired(self, now: Optional[float] = None) -> int:
        limit = now if now is not None else time.time()
        removed = 0
        with self._lock:
            for job_id, job in list(self._jobs.items()):
                if job.expires_at and job.expires_at < limit:
                    job.content = None
                    job.status = "expired"
                    removed += 1
        return removed


class AsyncRunner:
    """Executa renderizações em segundo plano e registra a auditoria do job."""

    def __init__(self, store: Optional[JobStore] = None, audit: Optional[AuditSink] = None,
                 policy: Optional[ExportPolicy] = None):
        self.policy = policy or (store.policy if store else ExportPolicy())
        self.store = store or JobStore(self.policy)
        self.audit = audit
        self._threads: Dict[str, threading.Thread] = {}

    def submit(self, job: Job, render_fn: Callable[[], bytes]) -> Job:
        job.status = PENDING
        self.store.save(job)
        thread = threading.Thread(
            target=self._run, args=(job, render_fn), daemon=True,
            name=f"ori-export-{job.job_id[:8]}",
        )
        self._threads[job.job_id] = thread
        thread.start()
        return job

    def _run(self, job: Job, render_fn: Callable[[], bytes]) -> None:
        job.status = RUNNING
        job.started_at = time.time()
        self.store.save(job)
        try:
            content = render_fn()
            if not isinstance(content, (bytes, bytearray)):
                raise ExportError("render_failed", "A renderização não retornou bytes.")
            content = bytes(content)
            job.content = content
            job.size_bytes = len(content)
            job.content_sha256 = hashlib.sha256(content).hexdigest()
            job.rows_done = job.rows_total
            job.status = DONE
        except Exception as exc:  # noqa: BLE001 - o job precisa registrar a falha
            job.status = FAILED
            job.error = f"{type(exc).__name__}: {exc}"
        finally:
            job.finished_at = time.time()
            if job.status == DONE:
                job.expires_at = job.finished_at + self.policy.job_ttl_seconds
            self.store.save(job)
            self._audit(job)

    def _audit(self, job: Job) -> None:
        if self.audit is None:
            return
        self.audit.record(make_event(
            audit_id=f"{job.job_id}-done",
            timestamp=_iso(job.finished_at or time.time()),
            tenant_id=job.tenant_id,
            actor_id=job.actor_id,
            actor_role=job.actor_role,
            context=job.context,
            format=job.fmt,
            mode="async",
            status="completed" if job.status == DONE else "failed",
            rows_requested=job.rows_total,
            rows_exported=job.rows_done,
            masked_fields=[],
            filters={},
            export_id=job.export_id,
            job_id=job.job_id,
            content_sha256=job.content_sha256 or None,
            size_bytes=job.size_bytes or None,
            source_app="ori_export",
        ))

    def wait(self, job_id: str, timeout: float = 10.0) -> Optional[Job]:
        thread = self._threads.get(job_id)
        if thread is not None:
            thread.join(timeout)
        return self.store.get(job_id)