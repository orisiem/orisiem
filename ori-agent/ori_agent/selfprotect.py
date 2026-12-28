"""Auto-proteção básica: instância única, permissões, integridade e relógio.

Limite declarado: não resiste a administrador local com privilégio total.
"""

from __future__ import annotations

import fcntl
import os
import stat
import time
from pathlib import Path
from typing import Any

from .crypto import sha256_file


class IntegrityError(Exception):
    """Falha de verificação de integridade do próprio agente."""


def acquire_singleton(lock_path: str | os.PathLike) -> int:
    """Trava exclusiva por host_id. Lança IntegrityError se já houver instância."""
    path = Path(lock_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(path, os.O_RDWR | os.O_CREAT, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError as exc:
        os.close(fd)
        raise IntegrityError("outra instância do agente está em execução") from exc
    os.write(fd, f"{os.getpid()}\n".encode("ascii"))
    return fd


def check_permissions(data_dir: str | os.PathLike) -> list[str]:
    """Verifica dono e modo do diretório de dados. Retorna avisos."""
    warnings: list[str] = []
    path = Path(data_dir)
    if not path.exists():
        return [f"diretório de dados ausente: {path}"]
    mode = stat.S_IMODE(path.stat().st_mode)
    if mode & 0o077:
        warnings.append(f"diretório de dados com permissão excessiva: {oct(mode)}")
    for name in ("token", "audit.jsonl", "queue.sqlite3"):
        candidate = path / name
        if candidate.exists():
            file_mode = stat.S_IMODE(candidate.stat().st_mode)
            if file_mode & 0o077:
                warnings.append(f"{name} com permissão excessiva: {oct(file_mode)}")
    return warnings


def verify_manifest(root: str | os.PathLike, manifest: dict[str, Any]) -> list[str]:
    """Compara o hash dos arquivos com o manifesto assinado. Retorna divergências."""
    problems: list[str] = []
    base = Path(root)
    files = manifest.get("files") or {}
    if not files:
        return ["manifesto sem lista de arquivos"]
    for relative, expected in files.items():
        target = base / relative
        actual = sha256_file(target)
        if actual is None:
            problems.append(f"arquivo ausente: {relative}")
        elif actual != expected:
            problems.append(f"hash divergente: {relative}")
    return problems


def check_clock_skew(previous_ts: float | None, now: float | None = None) -> float:
    """Retorna salto negativo em segundos (0 se o relógio avançou)."""
    now = time.time() if now is None else float(now)
    if previous_ts is None:
        return 0.0
    delta = now - float(previous_ts)
    return round(-delta, 3) if delta < -1.0 else 0.0