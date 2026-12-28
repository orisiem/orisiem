"""Contrato comum dos coletores, utilitários e FileTailer com offset persistido."""

from __future__ import annotations

import os
import re
import threading
import time
from dataclasses import dataclass, field
from typing import Any, Iterator

from ..config import StateStore
from ..ecs import truncate_raw


@dataclass
class CollectorContext:
    """Contexto compartilhado pelos coletores: identidade, estado e relógio."""

    tenant_id: str
    host_id: str
    host_profile: dict[str, Any]
    policy_version: int = 0
    state: StateStore | None = None
    clock: Any = time.time

    def now(self) -> float:
        return float(self.clock())


def raw_field(data: str | bytes | None, limit: int = 4096) -> dict[str, Any]:
    """Campo `raw` do ORI-ECS: texto truncado + metadados."""
    text, truncated, size = truncate_raw(data, limit)
    return {"text": text, "truncated": truncated, "bytes": size}


def decode_proc_net_address(hex_addr: str) -> tuple[str, int]:
    """Decodifica endereço de /proc/net/* (hex little-endian) em (ip, porta)."""
    addr, _, port_hex = str(hex_addr).partition(":")
    try:
        port = int(port_hex or "0", 16)
    except ValueError:
        port = 0
    try:
        if len(addr) == 8:
            raw = bytes.fromhex(addr)[::-1]
            return ".".join(str(b) for b in raw), port
        if len(addr) == 32:
            groups = [bytes.fromhex(addr[i : i + 8])[::-1] for i in range(0, 32, 8)]
            raw = b"".join(groups)
            return ":".join(raw[i : i + 2].hex() for i in range(0, 16, 2)), port
    except ValueError:
        pass
    return addr, port


class Collector:
    """Contrato base: configure → collect (gerador) → health/stop."""

    name = "base"
    capabilities: tuple[str, ...] = ()

    def __init__(self, ctx: CollectorContext) -> None:
        self.ctx = ctx
        self._cfg: dict[str, Any] = {}
        self._stop = threading.Event()
        self._errors: list[str] = []
        self._lock = threading.RLock()
        self._poll_seconds = 1.0
        self.counters: dict[str, int] = {}

    # ------------------------------------------------------------ configuração
    def configure(self, cfg: dict[str, Any]) -> None:
        self._cfg = dict(cfg or {})
        try:
            self._poll_seconds = max(0.05, float(self._cfg.get("poll_seconds", self._poll_seconds)))
        except (TypeError, ValueError):
            self._poll_seconds = 1.0
        self.on_configure()

    def on_configure(self) -> None:
        """Gancho para subclasses."""

    @property
    def cfg(self) -> dict[str, Any]:
        return self._cfg

    def cfg_get(self, key: str, default: Any = None) -> Any:
        return self._cfg.get(key, default)

    # ------------------------------------------------------------- ciclo de vida
    @property
    def should_stop(self) -> bool:
        return self._stop.is_set()

    def stop(self) -> None:
        self._stop.set()
        self.on_stop()

    def on_stop(self) -> None:
        """Gancho para subclasses."""

    def poll_interval(self) -> float:
        return self._poll_seconds

    # ------------------------------------------------------------------- coleta
    def collect(self) -> Iterator[dict[str, Any]]:
        raise NotImplementedError

    # ------------------------------------------------------- contadores e saúde
    def bump(self, name: str, delta: int = 1) -> None:
        with self._lock:
            self.counters[name] = self.counters.get(name, 0) + int(delta)

    def record_error(self, message: str) -> None:
        with self._lock:
            self._errors.append(str(message)[:300])
            del self._errors[:-10]
            self.counters["errors"] = self.counters.get("errors", 0) + 1

    def health(self) -> dict[str, Any]:
        with self._lock:
            return {
                "ok": not self._stop.is_set(),
                "detail": self._errors[-1] if self._errors else "ok",
                "counters": dict(self.counters),
            }


# ============================================================================
# FileTailer
# ============================================================================

@dataclass
class TailResult:
    lines: list[str] = field(default_factory=list)
    rotated: bool = False
    truncated: bool = False
    bytes_read: int = 0


class FileTailer:
    """Leitura incremental de arquivo com offset persistido no estado local.

    - offset gravado no StateStore sob chave estável (`files:<abspath>`);
    - rotação detectada por troca de (dev, ino) → recomeça do início do novo arquivo;
    - truncamento detectado por tamanho menor que o offset → recomeça do início;
    - linha incompleta no fim do arquivo não é consumida (offset só avança até o
      último `\\n`), evitando duplicação na próxima leitura;
    - multi-linha opcional: `multiline_start` é a regex que inicia novo registro;
    - `max_line_bytes` é respeitado como configurado (piso 1, sem piso artificial).
    """

    def __init__(
        self,
        path: str | os.PathLike,
        state: StateStore | None,
        *,
        max_line_bytes: int = 8192,
        read_from_end: bool = True,
        rotate_detect: str = "inode+size",
        multiline_start: str | None = None,
        key: str | None = None,
    ) -> None:
        self.path = str(path)
        self.state = state
        self.key = key or f"files:{os.path.abspath(self.path)}"
        # O limite configurado é respeitado: piso 1 evita valor inválido, mas
        # não impõe piso artificial que anule a configuração da política.
        try:
            configured = int(max_line_bytes)
        except (TypeError, ValueError):
            configured = 8192
        self.max_line_bytes = max(1, configured)
        self.read_from_end = bool(read_from_end)
        self.rotate_detect = str(rotate_detect)
        self.multiline_start = re.compile(multiline_start) if multiline_start else None
        self._lock = threading.Lock()
        self._buffer: list[str] = []
        self.lines_read = 0
        self.rotations = 0
        self.truncations = 0

    # ---------------------------------------------------------------- interno
    def _save(self, dev: int, ino: int, offset: int) -> None:
        if self.state is not None:
            self.state.set_offset(
                self.key, {"dev": int(dev), "ino": int(ino), "offset": int(offset)}
            )

    def _assemble_multiline(self, lines: list[str]) -> list[str]:
        out: list[str] = []
        for line in lines:
            if self.multiline_start is not None and self.multiline_start.search(line):
                if self._buffer:
                    out.append("\n".join(self._buffer))
                self._buffer = [line]
            elif self._buffer:
                self._buffer.append(line)
                if len(self._buffer) >= 200:
                    out.append("\n".join(self._buffer))
                    self._buffer = []
            else:
                out.append(line)
        return out

    # ------------------------------------------------------------------ público
    def read(self) -> TailResult:
        result = TailResult()
        try:
            st = os.stat(self.path)
        except OSError:
            return result
        if not os.path.isfile(self.path):
            return result

        dev, ino, size = st.st_dev, st.st_ino, st.st_size

        with self._lock:
            saved = (self.state.get_offset(self.key) if self.state is not None else None) or {}
            if not saved:
                offset = size if self.read_from_end else 0
                self._save(dev, ino, offset)
            else:
                offset = int(saved.get("offset", 0))
                saved_ident = (int(saved.get("dev", -1)), int(saved.get("ino", -1)))
                if saved_ident != (dev, ino):
                    if "inode" in self.rotate_detect:
                        result.rotated = True
                        self.rotations += 1
                        offset = 0
                    self._save(dev, ino, offset)
                if size < offset:
                    result.truncated = True
                    self.truncations += 1
                    offset = 0

            if size == offset:
                self._save(dev, ino, offset)
                return result

            try:
                with open(self.path, "rb") as fh:
                    fh.seek(offset)
                    chunk = fh.read(size - offset)
            except OSError:
                return result

            result.bytes_read = len(chunk)
            end = chunk.rfind(b"\n")
            if end == -1:
                # linha incompleta: não consome nada, aguarda o restante
                self._save(dev, ino, offset)
                return result

            complete = chunk[: end + 1]
            self._save(dev, ino, offset + end + 1)

            parts = complete.split(b"\n")
            if parts and parts[-1] == b"":
                parts.pop()
            for raw_line in parts:
                if raw_line.endswith(b"\r"):
                    raw_line = raw_line[:-1]
                if not raw_line.strip():
                    continue
                if len(raw_line) > self.max_line_bytes:
                    raw_line = raw_line[: self.max_line_bytes]
                result.lines.append(raw_line.decode("utf-8", errors="replace"))
            self.lines_read += len(result.lines)

        if self.multiline_start is not None:
            result.lines = self._assemble_multiline(result.lines)
        return result

    def flush(self) -> list[str]:
        """Devolve o registro multi-linha pendente (usado na parada)."""
        with self._lock:
            if self._buffer:
                out = ["\n".join(self._buffer)]
                self._buffer = []
                return out
        return []