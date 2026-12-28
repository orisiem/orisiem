"""Trilha de auditoria da remediacao (prova de conformidade)."""
from __future__ import annotations

#: Acoes auditadas (constantes para evitar strings soltas no codigo).
A_PLAN_CREATED = "plano.criado"
A_PLAN_UPDATED = "plano.atualizado"
A_PLAN_SUBMITTED = "plano.submetido"
A_PLAN_APPROVED = "plano.aprovado"
A_PLAN_REJECTED = "plano.rejeitado"
A_PLAN_CANCELLED = "plano.cancelado"
A_PLAN_BLOCKED = "plano.bloqueado"
A_EXEC_START = "execucao.inicio"
A_EXEC_DRYRUN = "execucao.simulacao"
A_EXEC_STEP = "execucao.passo"
A_EXEC_END = "execucao.fim"
A_EXEC_ABORT = "execucao.abortada"
A_SNAPSHOT = "snapshot.criado"
A_ROLLBACK = "rollback.executado"
A_RETEST = "reteste.registrado"
A_RETEST_REOPEN = "reteste.reaberto"
A_MITIGATION_CREATED = "mitigacao.criada"
A_MITIGATION_APPROVED = "mitigacao.aprovada"
A_MITIGATION_EXPIRED = "mitigacao.expirada"
A_FIXOPTION_CHANGE = "catalogo.alterado"
A_HOST_CHANGE = "host.alterado"
A_CRED_USE = "credencial.resolvida"
A_ACCESS_DENIED = "acesso.negado"


class AuditLog:
    def __init__(self, store):
        self.store = store

    def record(self, *, action: str, actor: str = "sistema",
               tenant_id: str | None = None, subject: str = "",
               detail: dict | None = None, role: str = "") -> int:
        return self.store.audit_append(
            tenant_id=tenant_id, actor=actor, action=action,
            subject=subject, detail=detail or {}, role=role)

    def verify(self) -> tuple[bool, int, int]:
        return self.store.audit_verify()

    def tail(self, tenant_id: str | None = None, limit: int = 50) -> list:
        return self.store.audit_rows(tenant_id=tenant_id, limit=limit)