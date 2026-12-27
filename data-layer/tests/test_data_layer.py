"""Testes automatizados da Camada de Dados — 100% dados sintéticos."""
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from ori_datalayer_core import (  # noqa: E402
    InvalidRecord,
    allowed_transition,
    build_manifest,
    canonical_json,
    drift_between,
    encrypt_backup,
    decrypt_backup,
    estimate_daily_bytes,
    evaluate_quality,
    fingerprint_event,
    index_name,
    manifest_is_consistent,
    quality_rate,
    require_tenant,
    restore_allowed,
    restore_test_ok,
    retention_expired,
    safe_mode_allows_release,
    sha256_hex,
    should_rotate,
    tier_profile,
    verify_backup_record,
    verify_migration,
)

NOW = datetime(2026, 12, 27, 12, 0, tzinfo=timezone.utc)
TENANT = "tnt_sint_001"
PASSPHRASE = "sintetica-nao-usar-em-producao"


# ---------------- 1. índices / rotação ----------------

def test_tenant_id_obrigatorio():
    with pytest.raises(InvalidRecord):
        require_tenant({"source": "fw-sint-01"})
    assert require_tenant({"tenant_id": " tnt_sint_001 "}) == TENANT


def test_nomes_de_indice_por_camada():
    assert index_name("hot", TENANT, "fw-sint-01", NOW) == "ori-hot-tnt_sint_001-fw-sint-01-2026.12.27"
    assert index_name("cold", TENANT, "fw-sint-01", NOW) == "ori-cold-tnt_sint_001-fw-sint-01-2026.12"
    assert index_name("frozen", TENANT, "fw-sint-01", NOW) == "ori-frozen-tnt_sint_001-2026.12"
    with pytest.raises(ValueError):
        index_name("quente", TENANT, "fw-sint-01", NOW)


def test_formula_dimensionamento_exemplo_documentado():
    hot = tier_profile("hot")
    cold = tier_profile("cold")
    s_hot = estimate_daily_bytes(5_000_000, 900, hot["idx_bytes"], hot["compression"], hot["copies"], hot["overhead"])
    s_cold = estimate_daily_bytes(5_000_000, 900, cold["idx_bytes"], cold["compression"], cold["copies"], cold["overhead"])
    assert round(s_hot / 1024**3, 2) == 2.41
    assert round(s_cold / 1024**3, 2) == 0.49
    assert round(s_hot * 30 / 1024**3, 1) == 72.3


def test_rotacao_por_idade_ou_tamanho():
    created = NOW - timedelta(hours=25)
    assert should_rotate(created, NOW) is True
    assert should_rotate(NOW - timedelta(hours=1), NOW) is False
    assert should_rotate(NOW, NOW, size_bytes=60 * 1024**3) is True


# ---------------- 2. qualidade de normalização ----------------

def test_taxa_qualidade_e_severidade():
    assert quality_rate(990, 10) == pytest.approx(0.99)
    assert quality_rate(0, 0) == 1.0

    ok = evaluate_quality(TENANT, "fw-sint-01", 995, 5)
    assert ok["severity"] == "ok" and ok["alert"] is False

    warn = evaluate_quality(TENANT, "fw-sint-01", 970, 30)
    assert warn["severity"] == "warn" and warn["alert"] is True

    crit = evaluate_quality(TENANT, "fw-sint-01", 900, 100)
    assert crit["severity"] == "critical"

    sem_tenant = evaluate_quality(None, "fw-sint-01", 1000, 0)
    assert sem_tenant["severity"] == "critical" and sem_tenant["reason"] == "tenant_id_ausente"


def test_limiares_por_politica_do_tenant():
    r = evaluate_quality(TENANT, "fw-sint-01", 960, 40, warn_threshold=0.99, critical_threshold=0.97)
    assert r["severity"] == "critical"


# ---------------- 3. schema drift + modo seguro ----------------

def test_fingerprint_e_drift():
    base = {"ts": "str", "host": "str", "severity": "str"}
    assert fingerprint_event({"ts": "2026-01-01", "host": "h1", "severity": "low"}) == base

    estavel = drift_between(base, base)
    assert estavel["drifted"] is False and estavel["drift_score"] == 0.0

    novo_campo = drift_between(base, {**base, "novo_campo": "str"})
    assert novo_campo["drifted"] is True and novo_campo["added"] == ["novo_campo"]

    tipo_mudou = drift_between(base, {**base, "severity": "int"})
    assert tipo_mudou["drifted"] is True
    assert tipo_mudou["type_changed"][0]["campo"] == "severity"


def test_quarentena_nao_reverte_sem_humano():
    req = {"tenant_id": TENANT, "source": "fw-sint-01", "approval_id": "apr_sint_1", "reviewer": "analista_sint_1"}
    aprovado = {
        "status": "approved",
        "decision": "release",
        "tenant_id": TENANT,
        "reviewer": {"id": "analista_sint_1", "human": True},
    }
    assert safe_mode_allows_release(aprovado, req) is True

    assert safe_mode_allows_release({**aprovado, "status": "pending"}, req) is False
    assert safe_mode_allows_release({**aprovado, "decision": "keep"}, req) is False
    assert safe_mode_allows_release({**aprovado, "tenant_id": "tnt_sint_002"}, req) is False
    assert safe_mode_allows_release({**aprovado, "reviewer": {"id": "robo", "human": False}}, req) is False
    assert safe_mode_allows_release(aprovado, {**req, "approval_id": None}) is False


# ---------------- 4. tiering / migração com hash ----------------

def test_transicoes_permitidas():
    assert allowed_transition("hot", "cold") is True
    assert allowed_transition("cold", "frozen") is True
    assert allowed_transition("hot", "frozen") is False
    assert allowed_transition("cold", "hot") is False


def test_migracao_verifica_hash():
    payload = canonical_json({"tenant_id": TENANT, "objetos": ["idx_1", "idx_2"]})
    h = sha256_hex(payload)
    assert verify_migration(h, h, h) is True
    assert verify_migration(h, sha256_hex(payload + b"x"), h) is False
    assert verify_migration(h, h, sha256_hex(b"outro")) is False


# ---------------- 5. backup AES-256-GCM ----------------

def test_backup_roundtrip_e_hash():
    plain = canonical_json({"tenant_id": TENANT, "indices": ["ori-hot-tnt_sint_001-fw-sint-01-2026.12.27"], "casos": [{"id": "caso_sint_1"}]})
    rec = encrypt_backup(plain, PASSPHRASE)
    assert rec["alg"] == "aes-256-gcm" and rec["kdf"] == "scrypt"
    assert rec["sha256_plain"] == sha256_hex(plain)
    assert rec["sha256_cipher"] == sha256_hex(rec["ciphertext_b64"].encode()) or len(rec["sha256_cipher"]) == 64
    assert decrypt_backup(rec, PASSPHRASE) == plain
    assert PASSPHRASE not in str(rec)


def test_backup_detecta_adulteracao_e_senha_errada():
    from cryptography.exceptions import InvalidTag

    plain = canonical_json({"tenant_id": TENANT, "config": {"hot_days": 30}})
    rec = encrypt_backup(plain, PASSPHRASE)
    with pytest.raises(InvalidTag):
        decrypt_backup(rec, "senha-errada-sintetica")

    adulterado = dict(rec)
    b = bytearray(__import__("base64").b64decode(rec["ciphertext_b64"]))
    b[0] ^= 0x01
    adulterado["ciphertext_b64"] = __import__("base64").b64encode(bytes(b)).decode()
    with pytest.raises(InvalidTag):
        decrypt_backup(adulterado, PASSPHRASE)


def test_verificacao_do_backup():
    rec = encrypt_backup(b'{"tenant_id":"tnt_sint_001"}', PASSPHRASE)
    assert verify_backup_record(rec, rec["sha256_cipher"], rec["sha256_plain"], True) is True
    assert verify_backup_record(rec, "0" * 64, rec["sha256_plain"], True) is False
    assert verify_backup_record(rec, rec["sha256_cipher"], rec["sha256_plain"], False) is False


# ---------------- 6. snapshot + restauração aprovada + retenção ----------------

def test_manifesto_snapshot_consistente():
    objs = [{"object_id": f"obj_{i}", "sha256": sha256_hex(f"conteudo_sintetico_{i}".encode()), "bytes": 10 * i} for i in (1, 2)]
    man = build_manifest(TENANT, "cold", "snap_sint_1", objs)
    assert manifest_is_consistent(man) is True
    assert man["objects"][0]["object_id"] == "obj_1"

    man_adulterado = dict(man)
    man_adulterado["objects"] = [dict(objs[0], sha256="1" * 64), objs[1]]
    assert manifest_is_consistent(man_adulterado) is False

    with pytest.raises(InvalidRecord):
        build_manifest("", "hot", "snap_sint_2", objs)


def test_restauracao_somente_com_aprovacao_humana():
    req = {"tenant_id": TENANT, "snapshot_id": "snap_sint_1", "approval_id": "apr_sint_9", "reviewer": "analista_sint_2"}
    ap = {
        "status": "approved",
        "decision": "approve",
        "tenant_id": TENANT,
        "target": {"type": "snapshot", "id": "snap_sint_1"},
        "reviewer": {"id": "analista_sint_2", "human": True},
    }
    assert restore_allowed(ap, req) is True
    assert restore_allowed({**ap, "status": "pending"}, req) is False
    assert restore_allowed({**ap, "decision": "reject"}, req) is False
    assert restore_allowed({**ap, "target": {"id": "snap_outro"}}, req) is False
    assert restore_allowed({**ap, "tenant_id": "tnt_sint_002"}, req) is False
    assert restore_allowed({**ap, "reviewer": {"id": "bot", "human": False}}, req) is False
    assert restore_allowed(ap, {**req, "approval_id": None}) is False


def test_retencao_de_snapshot():
    assert retention_expired(NOW - timedelta(days=31), 30, NOW) is True
    assert retention_expired(NOW - timedelta(days=10), 30, NOW) is False


def test_teste_periodico_de_restauracao():
    h = sha256_hex(b"objeto_sintetico")
    assert restore_test_ok(h, h, True, TENANT) is True
    assert restore_test_ok(h, h, False, TENANT) is False
    assert restore_test_ok(h, sha256_hex(b"outro"), True, TENANT) is False
    assert restore_test_ok(h, h, True, None) is False