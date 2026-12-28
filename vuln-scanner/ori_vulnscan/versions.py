# ori_vulnscan/versions.py
"""Comparacao de versoes normalizada (heuristica semver-like, documentada).

Nao substitui o comparador oficial do fabricante; serve para casar banners e
faixas de versao de CVE com precisao suficiente para triagem.
"""
from __future__ import annotations

import re

_LETTERS = {c: i + 1 for i, c in enumerate("abcdefghijklmnopqrstuvwxyz")}
_TOKEN = re.compile(r"\d+|[a-z]+")


def version_key(version: str) -> tuple:
    """'8.5p1' -> (8, 5, 16, 1); '1.0.1f' -> (1, 0, 1, 6); '2.4.49' -> (2, 4, 49)."""
    tokens = _TOKEN.findall((version or "").strip().lower())
    out: list[int] = []
    for token in tokens:
        if token.isdigit():
            out.append(int(token))
        else:
            out.append(_LETTERS.get(token[0], 0))
    return tuple(out)


def version_in(version: str, low: str | None, high: str | None) -> bool:
    """Faixa [low, high): low inclusivo, high exclusivo."""
    if not version:
        return False
    key = version_key(version)
    if low is not None and key < version_key(low):
        return False
    if high is not None and key >= version_key(high):
        return False
    return True


def version_in_ranges(version: str, intervals) -> bool:
    return any(version_in(version, lo, hi) for lo, hi in intervals)


def cycle_matches(version: str, cycle: str) -> bool:
    """Casa '2.2' com '2.2.34' (prefixo numerico)."""
    vkey = version_key(version)
    ckey = version_key(cycle)
    return bool(ckey) and vkey[: len(ckey)] == ckey