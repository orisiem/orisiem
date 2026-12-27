"""Operadores de comparacao de campo (allowlist explicita).

Cada operador e uma funcao pura sobre (valor_atual, valor_esperado).
Lista no valor atual combina por OR em qualquer operador; lista no valor
esperado tambem e OR, exceto em ``in``, onde a lista e o conjunto de opcoes.
"""
from __future__ import annotations

import fnmatch
import ipaddress
import re
from functools import lru_cache
from typing import Any

from ..errors import RuleError

OPERATORS: frozenset[str] = frozenset({
    "eq", "neq", "contains", "startswith", "endswith", "in",
    "gt", "gte", "lt", "lte", "exists", "cidr", "re", "glob",
})


def _text(value: Any) -> str:
    """Converte valor em texto para comparacao (None vira string vazia)."""
    return "" if value is None else str(value)


@lru_cache(maxsize=512)
def _regex(pattern: str) -> re.Pattern:
    """Compila (e memoriza) um regex; padrao invalido vira RuleError."""
    try:
        return re.compile(pattern, re.IGNORECASE)
    except re.error as exc:
        raise RuleError(f"regex invalido: {pattern!r}: {exc}") from exc


def _equal(actual: Any, expected: Any) -> bool:
    """Igualdade tolerante: listas sao OR, bool comparado como texto, numeros por valor."""
    if isinstance(expected, (list, tuple, set)):
        return any(_equal(actual, item) for item in expected)
    if isinstance(expected, bool) or isinstance(actual, bool):
        return str(actual).lower() == str(expected).lower()
    if isinstance(actual, (int, float)) and isinstance(expected, (int, float)):
        return float(actual) == float(expected)
    return _text(actual).lower() == _text(expected).lower()


def match_value(actual: Any, expected: Any, op: str = "eq") -> bool:
    """Compara `actual` com `expected` usando o operador informado.

    Lista em `actual` = OR entre os itens (qualquer operador).
    Lista em `expected` = OR (exceto em `in`, onde e o conjunto de opcoes).
    Operador desconhecido levanta RuleError.
    """
    if op not in OPERATORS:
        raise RuleError(f"operador desconhecido: {op!r}")
    if op == "exists":
        return (actual is not None) == bool(expected)
    if actual is None:
        return False
    if isinstance(actual, (list, tuple, set)):
        return any(match_value(item, expected, op) for item in actual)

    if op == "eq":
        return _equal(actual, expected)
    if op == "neq":
        return not _equal(actual, expected)
    if op == "in":
        options = expected if isinstance(expected, (list, tuple, set)) else [expected]
        return any(_equal(actual, item) for item in options)
    if op == "contains":
        if isinstance(expected, (list, tuple, set)):
            return any(match_value(actual, item, op) for item in expected)
        return _text(expected).lower() in _text(actual).lower()
    if op == "startswith":
        if isinstance(expected, (list, tuple, set)):
            return any(match_value(actual, item, op) for item in expected)
        return _text(actual).lower().startswith(_text(expected).lower())
    if op == "endswith":
        if isinstance(expected, (list, tuple, set)):
            return any(match_value(actual, item, op) for item in expected)
        return _text(actual).lower().endswith(_text(expected).lower())
    if op == "glob":
        return fnmatch.fnmatchcase(_text(actual).lower(), _text(expected).lower())
    if op == "re":
        return _regex(str(expected)).search(_text(actual)) is not None
    if op == "cidr":
        try:
            return ipaddress.ip_address(_text(actual)) in ipaddress.ip_network(
                str(expected), strict=False)
        except ValueError:
            return False
    if op in ("gt", "gte", "lt", "lte"):
        try:
            a, b = float(actual), float(expected)
        except (TypeError, ValueError):
            return False
        return {"gt": a > b, "gte": a >= b, "lt": a < b, "lte": a <= b}[op]
    raise RuleError(f"operador nao implementado: {op!r}")
