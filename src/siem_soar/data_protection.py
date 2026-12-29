"""Proteção de dados da plataforma ORI SIEM (blindagem do dono).

Regra do dono (2026-12-28): somente as contas do dono podem APAGAR dados
e EXPORTAR/copiar dados da plataforma e do aplicativo. Qualquer outra
conta pode inserir e operar normalmente, mas:

- exclusão (delete) é NEGADA (fail-closed) e a tentativa é auditada;
- exportação/cópia em massa é NEGADA e a tentativa é auditada;
- leitura e operação seguem o RBAC/ABAC normal (tenancy.py).

A lista de donos é configurável pela variável de ambiente
``ORI_OWNER_EMAILS`` (e-mails separados por vírgula). Sem a variável,
vale o padrão com o e-mail principal do dono do projeto.

Este módulo é a camada de política (policy enforcement point lógico):
serviços de dados devem chamar :func:`authorize` antes de executar
delete/export, e registrar o resultado na auditoria append-only.
"""

from __future__ import annotations

import os
from dataclasses import dataclass

_DEFAULT_OWNER_EMAILS = ("jcl.teixeira@gmail.com", "emerssao@gmail.com")

# Ações protegidas: somente o dono executa.
OWNER_ONLY_ACTIONS = frozenset({"delete", "export", "bulk_copy", "purge"})
# Ações operacionais liberadas para qualquer conta autorizada pelo RBAC.
OPERATIONAL_ACTIONS = frozenset({"insert", "update", "read", "execute", "approve"})


def owner_emails() -> frozenset[str]:
    """E-mails do dono (minúsculos), da env ORI_OWNER_EMAILS ou do padrão."""
    raw = os.environ.get("ORI_OWNER_EMAILS", "")
    emails = {e.strip().lower() for e in raw.split(",") if e.strip()}
    return frozenset(emails) if emails else frozenset(_DEFAULT_OWNER_EMAILS)


def is_owner(email: str | None) -> bool:
    """True somente se o e-mail pertence ao dono. Sem e-mail = False."""
    if not email:
        return False
    return email.strip().lower() in owner_emails()


@dataclass(frozen=True)
class Decision:
    allowed: bool
    reason: str
    action: str
    email: str | None


def authorize(action: str, email: str | None) -> Decision:
    """Decide se ``email`` pode executar ``action``.

    - Ações de dono (delete/export/bulk_copy/purge): só o dono.
    - Ações operacionais: liberadas aqui; o RBAC/ABAC decide o resto.
    - Ação desconhecida: NEGADA (fail-closed).
    """
    a = (action or "").strip().lower()
    if a in OWNER_ONLY_ACTIONS:
        if is_owner(email):
            return Decision(True, "dono autorizado", a, email)
        return Decision(False, "somente o dono pode apagar/exportar dados", a, email)
    if a in OPERATIONAL_ACTIONS:
        return Decision(True, "ação operacional", a, email)
    return Decision(False, f"ação desconhecida negada: {a!r}", a, email)


class DataProtectionError(PermissionError):
    """Levantada quando uma ação protegida é negada."""


def guard(action: str, email: str | None, audit=None) -> Decision:
    """Como :func:`authorize`, mas levanta e audita quando negado.

    ``audit`` é um callable opcional chamado com um dict do evento
    (ação, e-mail, resultado) — pensado para a auditoria append-only.
    """
    d = authorize(action, email)
    if audit is not None:
        audit(
            {
                "event": "data_protection.check",
                "action": d.action,
                "email": d.email,
                "result": "permitido" if d.allowed else "negado",
                "reason": d.reason,
            }
        )
    if not d.allowed:
        raise DataProtectionError(d.reason)
    return d
