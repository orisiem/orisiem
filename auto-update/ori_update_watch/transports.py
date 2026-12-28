"""Camada de transporte de comandos (substituivel em testes)."""

from __future__ import annotations

import subprocess
from dataclasses import dataclass


@dataclass
class CommandResult:
    returncode: int
    stdout: str = ""
    stderr: str = ""

    @property
    def ok(self) -> bool:
        return self.returncode == 0


class SubprocessTransport:
    """Transporte real. Usado apenas em execucao normal (nunca em testes)."""

    def __init__(self, timeout: int = 900) -> None:
        self.timeout = timeout

    def run(self, args: list[str], timeout: int | None = None) -> CommandResult:
        try:
            proc = subprocess.run(
                args,
                capture_output=True,
                text=True,
                timeout=timeout or self.timeout,
                check=False,
            )
            return CommandResult(proc.returncode, proc.stdout or "", proc.stderr or "")
        except FileNotFoundError as exc:
            return CommandResult(127, "", str(exc))
        except subprocess.TimeoutExpired:
            return CommandResult(124, "", "tempo esgotado")
        except OSError as exc:
            return CommandResult(126, "", str(exc))