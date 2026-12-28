"""Configuração local do agente, caminhos e estado persistente."""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any

DEFAULT_CONFIG: dict[str, Any] = {
    "tenant_id": "",
    "host_id": "",
    "data_dir": "/var/lib/ori-agent",
    "server": {
        "base_url": "https://ingest.ori.local",
        "ca_file": None,
        "client_cert": None,
        "client_key": None,
        "timeout_seconds": 15,
        "verify": True,
    },
    "token_file": "token",
    "heartbeat_seconds": 60,
    "policy_poll_seconds": 60,
    "log_level": "info",
    "quiet_mode": False,
    "max_queue_mb": 500,
    "min_free_mb": 200,
    "batch_bytes": 524288,
    "batch_events": 500,
    "flush_seconds": 5,
    "poll_interval_seconds": 1.0,
    "policy_keys": {},
}


class ConfigError(Exception):
    """Configuração local ausente ou inválida."""


def deep_merge(base: dict, override: dict) -> dict:
    """Mesclagem profunda: dicionários são combinados, listas são substituídas."""
    out = dict(base)
    for key, value in (override or {}).items():
        if isinstance(value, dict) and isinstance(out.get(key), dict):
            out[key] = deep_merge(out[key], value)
        else:
            out[key] = value
    return out


class Config:
    """Configuração local resolvida."""

    def __init__(self, raw: dict[str, Any], path: Path | None = None) -> None:
        self._raw = raw
        self.path = Path(path) if path else None

    # ------------------------------------------------------------------ carga
    @classmethod
    def load(cls, path: str | os.PathLike | None = None) -> "Config":
        candidates: list[Path] = []
        if path:
            candidates.append(Path(path))
        env = os.environ.get("ORI_AGENT_CONFIG")
        if env:
            candidates.append(Path(env))
        candidates.append(Path("/etc/ori-agent/config.json"))
        candidates.append(Path.cwd() / "config.json")

        found = next((c for c in candidates if c.is_file()), None)
        raw: dict[str, Any] = {}
        if found is not None:
            try:
                raw = json.loads(found.read_text(encoding="utf-8"))
            except json.JSONDecodeError as exc:
                raise ConfigError(f"configuração inválida em {found}: {exc}") from exc

        cfg = cls(deep_merge(DEFAULT_CONFIG, raw), found)
        cfg.validate()
        return cfg

    def validate(self) -> None:
        missing = [
            key for key in ("tenant_id", "host_id")
            if not str(self._raw.get(key) or "").strip()
        ]
        if missing:
            raise ConfigError(
                "campos obrigatórios ausentes na configuração: " + ", ".join(missing)
            )
        base_url = str((self._raw.get("server") or {}).get("base_url") or "")
        if not base_url.startswith(("https://", "http://")):
            raise ConfigError(
                "server.base_url deve começar com https:// (http:// apenas em teste local)"
            )

    # ------------------------------------------------------------- acesso geral
    def get(self, dotted: str, default: Any = None) -> Any:
        cur: Any = self._raw
        for part in dotted.split("."):
            if isinstance(cur, dict) and part in cur:
                cur = cur[part]
            else:
                return default
        return cur

    def set(self, dotted: str, value: Any) -> None:
        parts = dotted.split(".")
        cur = self._raw
        for part in parts[:-1]:
            cur = cur.setdefault(part, {})
        cur[parts[-1]] = value

    # ---------------------------------------------------------------- caminhos
    @property
    def tenant_id(self) -> str:
        return str(self._raw["tenant_id"])

    @property
    def host_id(self) -> str:
        return str(self._raw["host_id"])

    @property
    def data_dir(self) -> Path:
        return Path(self._raw["data_dir"])

    @property
    def server(self) -> dict[str, Any]:
        return dict(self._raw["server"])

    @property
    def queue_path(self) -> Path:
        return self.data_dir / "queue.sqlite3"

    @property
    def audit_path(self) -> Path:
        return self.data_dir / "audit.jsonl"

    @property
    def state_path(self) -> Path:
        return self.data_dir / "state.json"

    @property
    def policy_dir(self) -> Path:
        return self.data_dir / "policy"

    @property
    def token_path(self) -> Path:
        return self.data_dir / str(self._raw["token_file"])

    @property
    def policy_keys(self) -> dict[str, bytes]:
        """Chaves HMAC por key_id, em hexadecimal na configuração."""
        return {
            str(k): bytes.fromhex(str(v))
            for k, v in (self._raw.get("policy_keys") or {}).items()
        }

    def read_token(self) -> str:
        try:
            return self.token_path.read_text(encoding="utf-8").strip()
        except FileNotFoundError as exc:
            raise ConfigError(f"token de tenant ausente em {self.token_path}") from exc

    def ensure_dirs(self) -> None:
        for directory in (self.data_dir, self.policy_dir):
            directory.mkdir(parents=True, exist_ok=True)
            os.chmod(directory, 0o700)


class StateStore:
    """Estado local persistido: contador seq e offsets dos coletores."""

    def __init__(self, path: Path) -> None:
        self.path = Path(path)
        self._data: dict[str, Any] = {"seq": 0, "offsets": {}, "clock_skew": 0.0}
        self.load()

    def load(self) -> dict[str, Any]:
        if self.path.is_file():
            try:
                self._data.update(json.loads(self.path.read_text(encoding="utf-8")))
            except (json.JSONDecodeError, OSError):
                pass
        return self._data

    def save(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_suffix(".tmp")
        tmp.write_text(json.dumps(self._data, ensure_ascii=False), encoding="utf-8")
        os.chmod(tmp, 0o600)
        tmp.replace(self.path)

    def next_seq(self) -> int:
        """Sequência monotônica por host, nunca reinicia."""
        self._data["seq"] = int(self._data.get("seq", 0)) + 1
        return self._data["seq"]

    def get_offset(self, key: str) -> dict | None:
        return (self._data.get("offsets") or {}).get(key)

    def set_offset(self, key: str, value: dict) -> None:
        self._data.setdefault("offsets", {})[key] = value

    def set(self, key: str, value: Any) -> None:
        self._data[key] = value

    def get(self, key: str, default: Any = None) -> Any:
        return self._data.get(key, default)