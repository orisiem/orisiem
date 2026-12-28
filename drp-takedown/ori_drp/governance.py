"""Governança: aprovação humana, segregação de função e minimização LGPD."""
from __future__ import annotations

import hashlib
import re
from datetime import datetime, timedelta, timezone

from .errors import GovernanceError
from .models import parse_ts

# Quem pode aprovar um takedown. Sempre humano; nunca o próprio solicitante.
APPROVER_ROLES: frozenset[str] = frozenset({"coordenador", "juridico", "dpo", "aprovador"})

# Retenção padrão de casos encerrados (dias).
DEFAULT_RETENTION_DAYS = 365

_EMAIL_RE = re.compile(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}")
_PHONE_RE = re.compile(r"(?<!\d)(?:\+?\d{2}\s?)?(?:\(?\d{2}\)?\s?)?\d{4,5}[-\s]?\d{4}(?!\d)")
_CPF_RE = re.compile(r"\b\d{3}\.?\d{3}\.?\d{3}-?\d{2}\b")
_CARD_RE = re.compile(r"\b(?:\d[ -]*?){13,19}\b")


def redact_email(value: str) -> str:
    """Mantém os 2 primeiros caracteres do local-part e mascara o restante."""
    local, _, domain = value.partition("@")
    masked = (local[:2] + "***") if local else "***"
    return f"{masked}@{domain}"


def redact(value: str | None) -> str | None:
    """Minimiza dado pessoal em texto livre: e-mail, telefone, CPF e cartão."""
    if not value:
        return value
    out = _EMAIL_RE.sub(lambda m: redact_email(m.group(0)), value)
    out = _CPF_RE.sub("[CPF-REDIGIDO]", out)
    out = _CARD_RE.sub("[NUMERO-REDIGIDO]", out)
    out = _PHONE_RE.sub("[TELEFONE-REDIGIDO]", out)
    return out


def pseudo_hash(value: str) -> str:
    """Pseudonimiza um identificador pessoal (hash irreversível, sem segredo)."""
    return hashlib.sha256(("ori_drp|" + value.strip().lower()).encode("utf-8")).hexdigest()


def assert_approver_role(role: str) -> None:
    if role not in APPROVER_ROLES:
        raise GovernanceError(
            f"Papel '{role}' não tem permissão para aprovar takedown. "
            f"Papéis autorizados: {', '.join(sorted(APPROVER_ROLES))}."
        )


def assert_segregation(requester: str | None, approver: str) -> None:
    if requester and requester.strip().lower() == approver.strip().lower():
        raise GovernanceError(
            "Segregação de função: o solicitante não pode aprovar o próprio takedown."
        )


def retention_due(created_at: str, days: int = DEFAULT_RETENTION_DAYS) -> str:
    """Data-limite de retenção (UTC) para um caso encerrado."""
    base = parse_ts(created_at)
    return (base + timedelta(days=days)).astimezone(timezone.utc).replace(microsecond=0).isoformat()


def is_expired(created_at: str, days: int = DEFAULT_RETENTION_DAYS, now: datetime | None = None) -> bool:
    now = now or datetime.now(timezone.utc)
    return now >= parse_ts(retention_due(created_at, days)).astimezone(timezone.utc)