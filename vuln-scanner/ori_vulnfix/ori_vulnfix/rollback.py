"""Rollback por host: reverte somente o que foi executado.

Regras:
- nunca reverte host que nao foi tocado (apply nao executado);
- pacote -> versao anterior; config -> valor anterior; SO -> snapshot;
- rollback manual (`rollback_plan` / `rollback_host`) e automatico (chamado
  pelo executor em falha de verificacao);
- registra motivo, quem pediu e resultado por host; tudo auditado.

Nota: `target_type` e `config_adjustment` vivem aqui e sao reutilizados pelo
executor (evita import circular).
"""
from __future__ import annotations

import dataclasses as dc

from . import audit as A
from . import rbac
from .audit import AuditLog
from .models import (PlanStatus, RemediationKind, StepStatus, iso, new_id,
                     utcnow)
from .planner import ACTION_APPLY, ACTION_SNAPSHOT
from .rbac import AccessDenied
from .resolver import TARGET_CONFIG, TARGET_OS, TARGET_PACKAGE

RB_OK = "revertido"
RB_PARTIAL = "parcial"
RB_FAILED = "falhou"
RB_SKIPPED = "ignorado"


def target_type(step: dict) -> str:
    """Infere o tipo de alvo do passo: pacote, sistema operacional ou config."""
    explicit = step.get("target_type")
    if explicit in (TARGET_PACKAGE, TARGET_OS, TARGET_CONFIG):
        return explicit
    if step.get("kind") == RemediationKind.CONFIG.value:
        return TARGET_CONFIG
    rollback = step.get("rollback") or {}
    if rollback.get("acao") == "restaurar_snapshot" and not rollback.get("pacote"):
        return TARGET_OS
    return TARGET_PACKAGE


def config_adjustment(step: dict) -> dict:
    rollback = step.get("rollback") or {}
    return {
        "chave": str(step.get("config_key") or rollback.get("chave") or ""),
        "valor": str(step.get("config_value") or step.get("to_version") or ""),
        "valor_anterior": str(rollback.get("valor_anterior") or ""),
        "servico": str((step.get("impact") or {}).get("servico_afetado") or ""),
    }


class RollbackError(Exception):
    pass


class RollbackService:
    def __init__(self, store, agent, audit=None, clock=utcnow):
        self.store = store
        self.agent = agent
        self.audit = audit or AuditLog(store)
        self.clock = clock

    def _role(self, role) -> str:
        return getattr(role, "value", str(role))

    def _require(self, role, tenant_id, subject, actor):
        try:
            rbac.require(role, rbac.Permission.PLAN_ROLLBACK)
        except AccessDenied as exc:
            self.audit.record(action=A.A_ACCESS_DENIED, actor=actor,
                              role=self._role(role), tenant_id=tenant_id,
                              subject=subject,
                              detail={"acao": "rollback", "motivo": str(exc)})
            raise

    @staticmethod
    def _touched(steps: list, host: str) -> list:
        return [s for s in steps
                if s.get("host") == host and s.get("action") == ACTION_APPLY
                and s.get("status") in (StepStatus.DONE.value,
                                        StepStatus.FAILED.value)]

    def rollback_host(self, tenant_id, plan, host, *, actor, role="operator",
                      reason="", now=None) -> dict:
        """Reverte um host. `plan` pode ser dict (mutado no lugar) ou Plan."""
        now = now or self.clock()
        self._require(role, tenant_id, host, actor)
        data = plan if isinstance(plan, dict) else dc.asdict(plan)
        steps = [dc.asdict(s) if dc.is_dataclass(s) else dict(s)
                 for s in (data.get("steps") or [])]

        record = {"id": new_id("rbl"), "plan_id": data.get("id", ""), "host": host,
                  "tenant_id": tenant_id, "at": iso(now), "actor": actor,
                  "role": self._role(role), "motivo": reason or "",
                  "results": [], "status": RB_SKIPPED}

        touched = self._touched(steps, host)
        if not touched:
            record["motivo_detalhe"] = "host nao foi alterado; nada a reverter"
            self.audit.record(action=A.A_ROLLBACK, actor=actor,
                              role=self._role(role), tenant_id=tenant_id,
                              subject=host,
                              detail={"rollback": record["id"], "status": RB_SKIPPED,
                                      "motivo": "host_nao_alterado"})
            return record

        snapshot_id = ""
        for step in steps:
            if step.get("host") == host and step.get("action") == ACTION_SNAPSHOT \
                    and step.get("snapshot_id"):
                snapshot_id = step["snapshot_id"]
        if not snapshot_id:
            snapshot_id = next((s.get("snapshot_id") for s in touched
                                if s.get("snapshot_id")), "")

        ok_count = 0
        for step in reversed(touched):
            kind = target_type(step)
            try:
                if kind == TARGET_CONFIG:
                    ajuste = config_adjustment(step)
                    restore = {"chave": ajuste["chave"],
                               "valor_anterior": ajuste.get("valor_anterior") or "",
                               "valor": ajuste["valor"]}
                    out = self.agent.restaurar_config(host, restore)
                elif kind == TARGET_OS:
                    if snapshot_id:
                        out = self.agent.restaurar_snapshot(host, snapshot_id)
                    else:
                        out = self.agent.reverter_pacote(
                            host, step.get("package") or "",
                            step.get("from_version") or "")
                else:
                    out = self.agent.reverter_pacote(
                        host, step.get("package") or "",
                        step.get("from_version") or "")
            except Exception as exc:            # falha do adaptador nao derruba
                out = {"ok": False, "output": f"erro no adaptador: {exc}"}
            ok = bool(out.get("ok"))
            ok_count += 1 if ok else 0
            record["results"].append({
                "step_id": step.get("id"), "action": step.get("action"),
                "status": "revertido" if ok else "falhou",
                "output": out.get("output", "")})
            if ok:
                step["status"] = StepStatus.ROLLED_BACK.value
                step["output"] = f"revertido: {out.get('output', '')}"

        total = len(touched)
        record["status"] = (RB_OK if ok_count == total else
                            RB_PARTIAL if ok_count > 0 else RB_FAILED)

        data["steps"] = steps
        data.setdefault("rollbacks", []).append(record)
        apply_steps = [s for s in steps if s.get("action") == ACTION_APPLY]
        if apply_steps and all(
                s.get("status") in (StepStatus.ROLLED_BACK.value,
                                    StepStatus.PENDING.value,
                                    StepStatus.SKIPPED.value)
                for s in apply_steps):
            data["status"] = PlanStatus.ROLLED_BACK.value
        self.store.put(tenant_id, "plan", data, data.get("id"))

        self.audit.record(action=A.A_ROLLBACK, actor=actor, role=self._role(role),
                          tenant_id=tenant_id, subject=host,
                          detail={"rollback": record["id"], "status": record["status"],
                                  "motivo": reason or "", "passos": total})
        return record

    def rollback_plan(self, tenant_id, plan_id, actor, role="operator",
                      reason="", now=None) -> list:
        """Rollback manual de todos os hosts efetivamente alterados no plano."""
        now = now or self.clock()
        self._require(role, tenant_id, plan_id, actor)
        plan = self.store.get(tenant_id, "plan", plan_id)
        if plan is None:
            raise RollbackError(f"plano {plan_id} nao encontrado")
        hosts: list = []
        for step in plan.get("steps") or []:
            if step.get("action") == ACTION_APPLY and step.get("status") in (
                    StepStatus.DONE.value, StepStatus.FAILED.value) \
                    and step.get("host") not in hosts:
                hosts.append(step["host"])
        records = []
        for host in hosts:
            records.append(self.rollback_host(tenant_id, plan, host, actor=actor,
                                              role=role, reason=reason, now=now))
        return records