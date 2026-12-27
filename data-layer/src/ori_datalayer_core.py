"""ORI SIEM — Camada de Dados: funções de referência (100% originais, dados sintéticos)."""
from __future__ import annotations

import base64
import hashlib
import json
import os
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, Iterable, List, Optional

# ----------------------------- utilidades -----------------------------

class InvalidRecord(ValueError):
    """Registro inválido na camada de dados (ex.: tenant_id ausente)."""


def require_tenant(record: Dict[str, Any]) -> str:
    """Exige tenant_id não vazio em qualquer registro da camada de dados."""
    tenant = (record or {}).get("tenant_id")
    if not isinstance(tenant, str) or not tenant.strip():
        raise InvalidRecord("tenant_id_ausente")
    return tenant.strip()


def canonical_json(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


# ----------------------------- índices / rotação -----------------------------

def index_name(tier: str, tenant_id: str, source: str, when: datetime) -> str:
    """Nome de índice por camada/tenant/fonte/período."""
    require_tenant({"tenant_id": tenant_id})
    tier = tier.lower()
    if tier == "hot":
        return f"ori-hot-{tenant_id}-{source}-{when.strftime('%Y.%m.%d')}"
    if tier == "cold":
        return f"ori-cold-{tenant_id}-{source}-{when.strftime('%Y.%m')}"
    if tier == "frozen":
        return f"ori-frozen-{tenant_id}-{when.strftime('%Y.%m')}"
    raise ValueError(f"camada_desconhecida:{tier}")


def estimate_daily_bytes(
    events_per_day: int,
    doc_bytes: int,
    idx_bytes: int,
    compression: float,
    copies: int,
    overhead: float,
) -> float:
    """Fórmula: S_dia = N x (B_doc + B_idx) x F_comp x R_cópias x O_overhead."""
    return events_per_day * (doc_bytes + idx_bytes) * compression * copies * overhead


def tier_profile(tier: str) -> Dict[str, float]:
    profiles = {
        "hot": {"compression": 0.18, "copies": 2, "overhead": 1.15, "idx_bytes": 350},
        "cold": {"compression": 0.09, "copies": 1, "overhead": 1.20, "idx_bytes": 80},
    }
    if tier not in profiles:
        raise ValueError(f"camada_sem_perfil:{tier}")
    return profiles[tier]


def should_rotate(created_at: datetime, now: datetime, max_age_hours: int = 24, size_bytes: int = 0, max_size_bytes: int = 50 * 1024**3) -> bool:
    return (now - created_at) >= timedelta(hours=max_age_hours) or size_bytes >= max_size_bytes


# ----------------------------- normalização -----------------------------

def quality_rate(normalized: int, quarantine: int) -> float:
    total = normalized + quarantine
    return 1.0 if total == 0 else normalized / total


def evaluate_quality(
    tenant_id: Optional[str],
    source: str,
    normalized: int,
    quarantine: int,
    warn_threshold: float = 0.98,
    critical_threshold: float = 0.95,
) -> Dict[str, Any]:
    rate = quality_rate(normalized, quarantine)
    if not tenant_id:
        severity, reason = "critical", "tenant_id_ausente"
    elif rate < critical_threshold:
        severity, reason = "critical", "taxa_normalizacao_abaixo_limiar_critico"
    elif rate < warn_threshold:
        severity, reason = "warn", "taxa_normalizacao_abaixo_limiar_alerta"
    else:
        severity, reason = "ok", "qualidade_ok"
    return {
        "tenant_id": tenant_id,
        "source": source,
        "rate": round(rate, 6),
        "severity": severity,
        "reason": reason,
        "alert": severity != "ok",
    }


def fingerprint_event(event: Dict[str, Any]) -> Dict[str, str]:
    """Mapa campo -> tipo do evento canônico."""
    return {k: type(v).__name__ for k, v in sorted(event.items())}


def drift_between(baseline: Dict[str, str], current: Dict[str, str], threshold: float = 0.05) -> Dict[str, Any]:
    added = sorted(k for k in current if k not in baseline)
    removed = sorted(k for k in baseline if k not in current)
    changed = [{"campo": k, "de": baseline[k], "para": current[k]} for k in current if k in baseline and baseline[k] != current[k]]
    score = round((len(added) + len(removed) + len(changed)) / max(1, len(baseline)), 4)
    return {
        "added": added,
        "removed": removed,
        "type_changed": changed,
        "drift_score": score,
        "drifted": bool(added or removed) or score > threshold,
    }


def safe_mode_allows_release(approval: Dict[str, Any], request: Dict[str, Any]) -> bool:
    """Reversão de quarentena exige aprovação humana válida e coerente."""
    if not request.get("tenant_id") or not request.get("approval_id") or not request.get("reviewer"):
        return False
    if approval.get("status") != "approved" or approval.get("decision") != "release":
        return False
    if approval.get("tenant_id") != request.get("tenant_id"):
        return False
    reviewer = approval.get("reviewer") or {}
    return reviewer.get("human") is True and reviewer.get("id") == request.get("reviewer")


# ----------------------------- tiering -----------------------------

def verify_migration(pre_sha256: str, post_sha256: str, expected_sha256: str) -> bool:
    return bool(pre_sha256) and pre_sha256 == post_sha256 == expected_sha256


def allowed_transition(from_tier: str, to_tier: str) -> bool:
    return (from_tier, to_tier) in {("hot", "cold"), ("cold", "frozen")}


# ----------------------------- backup AES-256-GCM -----------------------------

def encrypt_backup(plaintext: bytes, passphrase: str, salt: Optional[bytes] = None, iv: Optional[bytes] = None) -> Dict[str, Any]:
    """Criptografa com AES-256-GCM (chave via scrypt). Sem segredos no retorno."""
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    salt = salt or os.urandom(16)
    iv = iv or os.urandom(12)
    key = hashlib.scrypt(passphrase.encode(), salt=salt, n=2**14, r=8, p=1, dklen=32)
    ct = AESGCM(key).encrypt(iv, plaintext, None)
    return {
        "alg": "aes-256-gcm",
        "kdf": "scrypt",
        "salt_b64": base64.b64encode(salt).decode(),
        "iv_b64": base64.b64encode(iv).decode(),
        "ciphertext_b64": base64.b64encode(ct).decode(),
        "sha256_plain": sha256_hex(plaintext),
        "sha256_cipher": sha256_hex(ct),
    }


def decrypt_backup(record: Dict[str, Any], passphrase: str) -> bytes:
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    salt = base64.b64decode(record["salt_b64"])
    iv = base64.b64decode(record["iv_b64"])
    ct = base64.b64decode(record["ciphertext_b64"])
    key = hashlib.scrypt(passphrase.encode(), salt=salt, n=2**14, r=8, p=1, dklen=32)
    return AESGCM(key).decrypt(iv, ct, None)


def verify_backup_record(record: Dict[str, Any], stored_sha256: str, plaintext_sha256: str, decrypt_ok: bool) -> bool:
    return (
        stored_sha256 == record.get("sha256_cipher")
        and plaintext_sha256 == record.get("sha256_plain")
        and decrypt_ok is True
    )


# ----------------------------- snapshot -----------------------------

def build_manifest(tenant_id: str, tier: str, snapshot_id: str, objects: Iterable[Dict[str, Any]]) -> Dict[str, Any]:
    require_tenant({"tenant_id": tenant_id})
    objs = sorted(
        [{"object_id": o["object_id"], "sha256": o["sha256"], "bytes": o.get("bytes", 0)} for o in objects],
        key=lambda o: o["object_id"],
    )
    manifest = {"tenant_id": tenant_id, "tier": tier, "snapshot_id": snapshot_id, "objects": objs}
    manifest["manifest_sha256"] = sha256_hex(canonical_json(manifest))
    return manifest


def manifest_is_consistent(manifest: Dict[str, Any]) -> bool:
    if not manifest.get("tenant_id") or not manifest.get("manifest_sha256"):
        return False
    objs = manifest.get("objects") or []
    if not objs:
        return False
    if any(len(str(o.get("sha256", ""))) != 64 for o in objs):
        return False
    body = {k: v for k, v in manifest.items() if k != "manifest_sha256"}
    return sha256_hex(canonical_json(body)) == manifest["manifest_sha256"]


def retention_expired(created_at: datetime, retention_days: int, now: Optional[datetime] = None) -> bool:
    now = now or datetime.now(timezone.utc)
    return (now - created_at) >= timedelta(days=retention_days)


def restore_allowed(approval: Dict[str, Any], request: Dict[str, Any]) -> bool:
    """Restauração SOMENTE com aprovação humana explícita e coerente."""
    if not request.get("tenant_id") or not request.get("snapshot_id") or not request.get("approval_id") or not request.get("reviewer"):
        return False
    if approval.get("status") != "approved" or approval.get("decision") != "approve":
        return False
    if approval.get("tenant_id") != request.get("tenant_id"):
        return False
    target = approval.get("target") or {}
    if target.get("id") != request.get("snapshot_id"):
        return False
    reviewer = approval.get("reviewer") or {}
    return reviewer.get("human") is True and reviewer.get("id") == request.get("reviewer")


def restore_test_ok(restored_sha256: str, expected_sha256: str, sandbox: bool, tenant_id: Optional[str]) -> bool:
    return bool(tenant_id) and sandbox is True and restored_sha256 == expected_sha256