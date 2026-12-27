"""Execucoes persistentes de playbooks SOAR.

O Runner de :mod:`orisiem.soar` executa um playbook de uma vez. Para
retomar uma execucao pausada em aprovacao (``paused_approval``) depois de
um reinicio, o :class:`PersistentRunner` grava o estado em SQLite:

- contexto do alerta (para re-renderizar parametros na retomada);
- indice do proximo passo (``current_step``);
- trilha de passos executados (``trail``);
- passos ja aprovados (``approved``).

O aprovador chama :meth:`PersistentRunner.approve` com o id da execucao
e o id do passo; a execucao continua a partir do passo aprovado.
"""
from __future__ import annotations

import json
import sqlite3
import threading
import uuid
from datetime import datetime, timezone
from typing import Any

from .errors import ConnectorError
from .models import Alert
from .soar import ActionRegistry, Playbook, render_deep


def _now() -> str:
    """Instante atual em ISO-8601 UTC."""
    return datetime.now(timezone.utc).isoformat()


class ExecutionStore:
    """Persistencia das execucoes de playbook em SQLite."""

    def __init__(self, path: str = ":memory:") -> None:
        self._lock = threading.Lock()
        self._conn = sqlite3.connect(path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        if path != ":memory:":
            self._conn.execute("PRAGMA journal_mode=WAL")
        with self._conn:
            self._conn.execute("""
                CREATE TABLE IF NOT EXISTS executions (
                    id TEXT PRIMARY KEY,
                    tenant_id TEXT NOT NULL,
                    playbook_id TEXT NOT NULL,
                    alert_id TEXT NOT NULL,
                    status TEXT NOT NULL,
                    current_step INTEGER NOT NULL,
                    context TEXT NOT NULL,
                    trail TEXT NOT NULL,
                    approved TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL)""")

    @staticmethod
    def _row(row: sqlite3.Row) -> dict[str, Any]:
        return {
            "id": row["id"],
            "tenant_id": row["tenant_id"],
            "playbook_id": row["playbook_id"],
            "alert_id": row["alert_id"],
            "status": row["status"],
            "current_step": row["current_step"],
            "context": json.loads(row["context"]),
            "trail": json.loads(row["trail"]),
            "approved": json.loads(row["approved"]),
            "created_at": row["created_at"],
            "updated_at": row["updated_at"],
        }

    def create(self, tenant_id: str, playbook_id: str, alert_id: str,
               context: dict[str, Any]) -> dict[str, Any]:
        """Cria uma execucao nova em status running."""
        execution_id = str(uuid.uuid4())
        now = _now()
        with self._lock:
            self._conn.execute(
                "INSERT INTO executions VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                (execution_id, tenant_id, playbook_id, alert_id, "running", 0,
                 json.dumps(context, default=str), json.dumps([]),
                 json.dumps([]), now, now))
            self._conn.commit()
        return self.get(tenant_id, execution_id) or {}

    def get(self, tenant_id: str, execution_id: str) -> dict[str, Any] | None:
        """Le uma execucao do tenant; None se nao existir ou for de outro."""
        row = self._conn.execute(
            "SELECT * FROM executions WHERE id=? AND tenant_id=?",
            (execution_id, tenant_id)).fetchone()
        return self._row(row) if row else None

    def list(self, tenant_id: str, limit: int = 100) -> list[dict[str, Any]]:
        """Lista as execucoes do tenant, mais recentes primeiro."""
        rows = self._conn.execute(
            "SELECT * FROM executions WHERE tenant_id=? "
            "ORDER BY created_at DESC LIMIT ?",
            (tenant_id, limit)).fetchall()
        return [self._row(row) for row in rows]

    def save(self, tenant_id: str, execution_id: str, *, status: str,
             current_step: int, trail: list[dict[str, Any]],
             approved: list[str]) -> dict[str, Any] | None:
        """Atualiza o estado da execucao."""
        with self._lock:
            self._conn.execute(
                "UPDATE executions SET status=?, current_step=?, trail=?, approved=?, "
                "updated_at=? WHERE id=? AND tenant_id=?",
                (status, current_step, json.dumps(trail, default=str),
                 json.dumps(approved), _now(), execution_id, tenant_id))
            self._conn.commit()
        return self.get(tenant_id, execution_id)


class PersistentRunner:
    """Executa playbooks com estado persistido e retomada apos aprovacao."""

    def __init__(self, registry: ActionRegistry, store: ExecutionStore,
                 tenant_id: str = "default") -> None:
        self.registry = registry
        self.store = store
        self.tenant_id = tenant_id

    def start(self, playbook: Playbook, alert: Alert) -> dict[str, Any]:
        """Cria a execucao e roda ate pausar em aprovacao, terminar ou falhar."""
        execution = self.store.create(self.tenant_id, playbook.id, alert.id,
                                      {"alert": alert.to_dict()})
        return self._advance(playbook, execution)

    def approve(self, playbook: Playbook, execution_id: str,
                step_id: str) -> dict[str, Any]:
        """Registra a aprovacao do passo e retoma a execucao a partir dele."""
        execution = self.store.get(self.tenant_id, execution_id)
        if execution is None:
            raise ConnectorError(f"execucao nao encontrada: {execution_id}")
        step_ids = [step.id for step in playbook.steps]
        if step_id not in step_ids:
            raise ConnectorError(f"passo desconhecido no playbook: {step_id}")
        approved = list(execution["approved"])
        if step_id not in approved:
            approved.append(step_id)
        execution["approved"] = approved
        execution["current_step"] = step_ids.index(step_id)
        execution["status"] = "running"
        return self._advance(playbook, execution)

    def _advance(self, playbook: Playbook,
                 execution: dict[str, Any]) -> dict[str, Any]:
        """Roda os passos a partir de current_step e persiste o resultado."""
        context = execution["context"]
        trail = list(execution["trail"])
        approved = list(execution["approved"])
        index = int(execution["current_step"])
        status = "ok"
        while index < len(playbook.steps):
            step = playbook.steps[index]
            if step.requires_approval and step.id not in approved:
                trail.append({"step": step.id, "status": "awaiting_approval"})
                status = "paused_approval"
                break
            params = render_deep(dict(step.params), context)
            attempts = max(0, int(step.retries)) + 1
            last_error: str | None = None
            for attempt in range(attempts):
                try:
                    result = self.registry.run(step.action, params)
                except ConnectorError as exc:
                    last_error = str(exc)
                    continue
                trail.append({"step": step.id, "status": "ok",
                              "result": result, "attempts": attempt + 1})
                break
            else:
                trail.append({"step": step.id, "status": "error",
                              "error": last_error, "attempts": attempts})
                if step.on_error == "stop":
                    status = "error"
                    break
            index += 1
        saved = self.store.save(self.tenant_id, execution["id"], status=status,
                                current_step=index, trail=trail, approved=approved)
        return saved or execution
