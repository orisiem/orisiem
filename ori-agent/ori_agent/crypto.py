"""Primitivas criptográficas: canonicalização, hash, HMAC e identificadores.

O protótipo assina com HMAC-SHA256 por tenant (chave simétrica).
A troca por Ed25519 está isolada em sign_bytes/verify_bytes.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import time
from pathlib import Path
from typing import Any

_ALPHABET = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
HASH_CHUNK = 1 << 20


class CryptoError(Exception):
    """Falha de verificação criptográfica."""


def canonical_bytes(obj: Any) -> bytes:
    """Serialização canônica: chaves ordenadas, sem espaços, UTF-8."""
    return json.dumps(
        obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str
    ).encode("utf-8")


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: str | os.PathLike, max_bytes: int | None = None) -> str | None:
    """Hash de arquivo, com teto opcional. Retorna None se ilegível."""
    try:
        h = hashlib.sha256()
        remaining = max_bytes if max_bytes is not None else -1
        with open(path, "rb") as fh:
            while True:
                if remaining == 0:
                    break
                size = HASH_CHUNK if remaining < 0 else min(HASH_CHUNK, remaining)
                chunk = fh.read(size)
                if not chunk:
                    break
                h.update(chunk)
                if remaining > 0:
                    remaining -= len(chunk)
        return h.hexdigest()
    except OSError:
        return None


def sign_bytes(key: bytes, payload: bytes) -> str:
    return base64.b64encode(hmac.new(key, payload, hashlib.sha256).digest()).decode("ascii")


def verify_bytes(key: bytes, payload: bytes, signature: str) -> bool:
    expected = sign_bytes(key, payload)
    return hmac.compare_digest(expected, str(signature or ""))


def sign_object(key: bytes, obj: dict[str, Any], exclude: tuple[str, ...] = ("signature",)) -> str:
    payload = {k: v for k, v in obj.items() if k not in exclude}
    return sign_bytes(key, canonical_bytes(payload))


def verify_object(key: bytes, obj: dict[str, Any]) -> bool:
    signature = (obj.get("signature") or {}).get("value") if isinstance(obj.get("signature"), dict) else None
    if not signature:
        return False
    return verify_bytes(key, canonical_bytes({k: v for k, v in obj.items() if k != "signature"}), signature)


def load_key_file(path: str | os.PathLike) -> bytes:
    raw = Path(path).read_bytes().strip()
    try:
        return bytes.fromhex(raw.decode("ascii"))
    except ValueError:
        return raw


def _b32(value: int, length: int) -> str:
    chars = []
    for _ in range(length):
        chars.append(_ALPHABET[value & 0x1F])
        value >>= 5
    return "".join(reversed(chars))


def new_id() -> str:
    """Identificador ordenável por tempo (26 caracteres), único por evento."""
    millis = int(time.time() * 1000)
    random_part = int.from_bytes(os.urandom(10), "big")
    return _b32(millis, 10) + _b32(random_part, 16)