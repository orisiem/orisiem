# ori_vulnscan/audit.py
"""Trilha de auditoria encadeada (prova de conformidade)."""
from __future__ import annotations

#: Acoes auditadas (constantes para evitar strings soltas no codigo).
A_SCAN_START = "scan.inicio"
A_SCAN_END = "scan.fim"
A_SCAN_BLOCK = "scan.bloqueado"
A_PORT_OPEN = "scan.servico_detectado"
A_FINDING_OPEN = "finding.aberto"
A_FINDING_UPDATE = "finding.atualizado"
A_FINDING_REOPEN = "finding.regressao"
A_FINDING_STATE = "finding.transicao"
A_POLICY_CHANGE = "policy.alterada"
A_CRED_USE = "credencial.resolvida"
A_INTEL_LOAD = "intel.carregada"


class AuditLog:
    def __init__(self, store):
        self.store = store

    def record(self, *, action: str, actor: str = "sistema",
               tenant_id: str | None = None, subject: str = "",
               detail: dict | None = None) -> int:
        return self.store.audit_append(
            tenant_id=tenant_id, actor=actor, action=action,
            subject=subject, detail=detail or {},
        )

    def verify(self) -> tuple[bool, int, int]:
        return self.store.audit_verify()

    def tail(self, tenant_id: str | None = None, limit: int = 50) -> list[dict]:
        return self.store.audit_rows(tenant_id=tenant_id, limit=limit)