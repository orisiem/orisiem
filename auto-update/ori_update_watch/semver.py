"""Versionamento semantico (X.Y.Z) sem dependencias externas."""

from __future__ import annotations

import re

_RE = re.compile(r"^v?(\d+)\.(\d+)\.(\d+)(?:[-+].*)?$")


def is_valid(version: str) -> bool:
    return bool(_RE.match((version or "").strip()))


def parse(version: str) -> tuple[int, int, int]:
    m = _RE.match((version or "").strip())
    if not m:
        raise ValueError(f"versao invalida: {version!r}")
    return int(m.group(1)), int(m.group(2)), int(m.group(3))


def compare(a: str, b: str) -> int:
    pa, pb = parse(a), parse(b)
    return (pa > pb) - (pa < pb)


def gt(a: str, b: str) -> bool:
    return compare(a, b) > 0


def bump(version: str, kind: str) -> str:
    """kind: patch | minor | major. Major so deve ser usado de forma manual."""
    major, minor, patch = parse(version)
    if kind == "major":
        return f"{major + 1}.0.0"
    if kind == "minor":
        return f"{major}.{minor + 1}.0"
    if kind == "patch":
        return f"{major}.{minor}.{patch + 1}"
    raise ValueError(f"tipo de bump invalido: {kind!r}")


def diff_level(installed: str, target: str) -> str:
    """Retorna o nivel da diferenca: major | minor | patch | none."""
    pi, pt = parse(installed), parse(target)
    if pi == pt:
        return "none"
    if pi[0] != pt[0]:
        return "major"
    if pi[1] != pt[1]:
        return "minor"
    return "patch"