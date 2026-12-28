# ori_discover/signing.py
"""Manifesto assinado dos instaladores do ORI AGENT (HMAC-SHA256).

A chave vive em ambiente/cofre (ORI_AGENT_INSTALLER_HMAC_KEY). Em produção
recomenda-se trocar por assinatura assimétrica (Ed25519) quando o servidor
tiver o módulo criptográfico disponível — ver docs/LIMITACOES.md.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import re

from .models import canonical_json

MANIFEST_FILENAME = "manifest.json"
ENV_MANIFEST_KEY = "ORI_AGENT_INSTALLER_HMAC_KEY"
VERSION_RE = re.compile(r"^[0-9A-Za-z._-]{1,32}$")
DIGEST_RE = re.compile(r"^[0-9a-f]{64}$")


class ManifestError(RuntimeError):
    """Manifesto ausente, inválido ou com assinatura divergente."""


def artifact_filename(version: str, channel: str) -> str:
    return f"ori-agent-{version}-{channel}.pkg"


def canonical_manifest_body(version: str, digests: dict, signed_at: str = "") -> dict:
    return {"version": str(version),
            "digests": {str(k): str(v).lower() for k, v in sorted(digests.items())},
            "signed_at": str(signed_at or "")}


def sign_manifest(key: str, version: str, digests: dict, signed_at: str = "") -> str:
    body = canonical_manifest_body(version, digests, signed_at)
    return hmac.new(str(key).encode("utf-8"), canonical_json(body).encode("utf-8"),
                    hashlib.sha256).hexdigest()


def file_sha256(path: str) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


class InstallerManifest:
    def __init__(self, version: str, digests: dict, signed_at: str = "", signature: str = ""):
        self.version = str(version)
        self.digests = {str(k): str(v).lower() for k, v in dict(digests).items()}
        self.signed_at = str(signed_at or "")
        self.signature = str(signature or "")


def load_manifest(installer_dir: str) -> InstallerManifest:
    path = os.path.join(str(installer_dir), MANIFEST_FILENAME)
    if not os.path.isfile(path):
        raise ManifestError(f"manifesto de instaladores ausente: {path}")
    try:
        with open(path, "r", encoding="utf-8") as fh:
            data = json.load(fh)
    except (OSError, ValueError) as exc:
        raise ManifestError(f"manifesto ilegível: {exc}") from exc
    if not isinstance(data, dict):
        raise ManifestError("manifesto deve ser um objeto JSON")
    version = str(data.get("version", ""))
    if not VERSION_RE.match(version):
        raise ManifestError("versão inválida no manifesto")
    digests = data.get("digests") or {}
    if not isinstance(digests, dict) or not digests:
        raise ManifestError("manifesto sem digests")
    clean = {}
    for channel, digest in digests.items():
        digest = str(digest).lower()
        if not DIGEST_RE.match(digest):
            raise ManifestError(f"digest inválido para o canal {channel!r}")
        clean[str(channel)] = digest
    return InstallerManifest(version=version, digests=clean,
                             signed_at=str(data.get("signed_at", "")),
                             signature=str(data.get("signature", "")))


def verify_signature(manifest: InstallerManifest, key: str) -> bool:
    if not key:
        raise ManifestError(f"chave de verificação ausente: defina {ENV_MANIFEST_KEY}")
    if not manifest.signature:
        raise ManifestError("manifesto sem assinatura")
    expected = sign_manifest(key, manifest.version, manifest.digests, manifest.signed_at)
    if not hmac.compare_digest(expected, manifest.signature):
        raise ManifestError("assinatura do manifesto inválida")
    return True


def verify_artifact(installer_dir: str, manifest: InstallerManifest, version: str, channel: str) -> str:
    """Confere o artefato local contra o manifesto assinado e devolve o digest."""
    digest = manifest.digests.get(channel)
    if not digest:
        raise ManifestError(f"canal {channel!r} não consta no manifesto assinado")
    path = os.path.join(str(installer_dir), channel, artifact_filename(version, channel))
    if not os.path.isfile(path):
        raise ManifestError(f"artefato ausente: {path}")
    actual = file_sha256(path)
    if not hmac.compare_digest(actual, digest):
        raise ManifestError("digest do artefato diverge do manifesto assinado")
    return digest