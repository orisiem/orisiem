"""Mascaramento de campos sensíveis (LGPD) por nome, tipo e papel.

Ordem de avaliação das regras:
  1. email     — campo de e-mail
  2. username  — identidade de usuário / UPN (preserva o domínio quando há '@')
  3. document  — CPF / CNPJ
  4. phone     — telefone / celular / MSISDN
  5. secret    — token, senha, chave, cookie, JWT
  6. ip        — endereço IPv4 / IPv6
  7. card      — cartão de crédito
  8. identity  — nome completo, documento de identidade, endereço, nascimento
"""
from __future__ import annotations

import re
from typing import Any, Dict, Iterable, List, Sequence, Tuple

from .models import Column

# (regex sobre o nome do campo, regra de mascaramento)
FIELD_RULES: Tuple[Tuple[re.Pattern, str], ...] = (
    (re.compile(r"(e?_?mail|correio)", re.I), "email"),
    # Identidade de usuário: cobre "user", "user_name", "src_user", "usuario",
    # "login", "account", "upn". Vem antes de "identity" para que valores em
    # formato UPN/e-mail preservem o domínio (ex.: u***@c***.local).
    (re.compile(
        r"(^|_)(user|usuario|username|user_?name|login|account|upn|principal)(_|$)",
        re.I), "username"),
    (re.compile(r"(^|_)(cpf|cnpj)(_|$)", re.I), "document"),
    (re.compile(r"(phone|telefone|celular|whatsapp|fone|msisdn)", re.I), "phone"),
    (re.compile(r"(token|secret|password|senha|api_?key|credential|authorization|cookie|jwt)", re.I), "secret"),
    (re.compile(r"(^|_)(ip|ip_?addr|src_?ip|dst_?ip|remote_?addr)(_|$)", re.I), "ip"),
    (re.compile(r"(card|cartao|credit)", re.I), "card"),
    (re.compile(r"(passport|rg_?number|cnh|birth|nascimento|full_?name|address|endereco)", re.I), "identity"),
)


def rule_for(field: str) -> str:
    for pattern, rule in FIELD_RULES:
        if pattern.search(field):
            return rule
    return "generic"


def _digits(value: Any) -> str:
    return re.sub(r"\D", "", str(value))


def _mask_email(value: Any) -> str:
    text = str(value)
    if "@" not in text:
        return "***"
    local, _, domain = text.partition("@")
    head = (local[:1] + "***") if local else "***"
    dparts = domain.split(".")
    dname = (dparts[0][:1] + "***") if dparts and dparts[0] else "***"
    tld = ("." + dparts[-1]) if len(dparts) > 1 else ""
    return f"{head}@{dname}{tld}"


def _mask_ip(value: Any) -> str:
    text = str(value)
    if ":" in text:                       # IPv6
        parts = text.split(":")
        return f"{parts[0]}:***"
    parts = text.split(".")
    if len(parts) == 4:
        return f"{parts[0]}.{parts[1]}.***.***"
    return "***"


def mask_value(field: str, value: Any, rule: str, strict: bool = False) -> Any:
    if value is None or value == "":
        return value
    if rule == "secret":
        return "***"
    if rule == "email":
        return _mask_email(value)
    if rule == "username":
        text = str(value)
        if "@" in text:                   # UPN / e-mail corporativo
            return _mask_email(text)
        return (text[:1] + "***") if text else "***"
    if rule == "ip":
        return _mask_ip(value)
    if rule == "phone":
        d = _digits(value)
        return "***" + (d[-4:] if len(d) >= 4 else "")
    if rule == "document":
        d = _digits(value)
        return "***.***.***-" + (d[-2:] if len(d) >= 2 else "**")
    if rule == "card":
        d = _digits(value)
        return "**** **** **** " + (d[-4:] if len(d) >= 4 else "****")
    if rule == "identity":
        text = str(value)
        return (text[:1] + "***") if text else "***"
    # genérico / campo marcado sensível
    if strict:
        return "***"
    text = str(value)
    return (text[:1] + "***") if text else "***"


def mask_rows(
    columns: Sequence[Column],
    rows: Iterable[Dict[str, Any]],
    level: str = "standard",
) -> Tuple[List[Dict[str, Any]], List[str]]:
    """Aplica mascaramento e devolve (linhas mascaradas, campos mascarados)."""
    strict = (level == "strict")
    rules: Dict[str, str] = {}
    for col in columns:
        if col.sensitive:
            rules[col.name] = "secret" if col.kind != "text" else rule_for(col.name)
            if rules[col.name] == "generic":
                rules[col.name] = "identity"
        else:
            rule = rule_for(col.name)
            if rule != "generic":
                rules[col.name] = rule

    masked_fields: List[str] = []
    out: List[Dict[str, Any]] = []
    for row in rows:
        new_row = dict(row)
        for field, rule in rules.items():
            if field in new_row and new_row[field] not in (None, ""):
                before = new_row[field]
                after = mask_value(field, before, rule, strict)
                if after != before:
                    new_row[field] = after
                    if field not in masked_fields:
                        masked_fields.append(field)
        out.append(new_row)
    return out, sorted(masked_fields)