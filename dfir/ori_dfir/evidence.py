# ori_dfir/evidence.py
"""Evidencias: registro, hash, reverificacao, custodia e copias de trabalho.

Regra absoluta: o modulo NUNCA escreve no arquivo de evidencia (somente 'rb').
"""
from __future__ import annotations

import hashlib
import os
import shutil

from .errors import IntegrityError, NotFound, ValidationError
from .models import SOURCE_TYPES
from .timeutil import parse_timestamp


def hash_file(path: str, chunk_size: int = 1024 * 1024) -> tuple[str, int]:
    """SHA-256 e tamanho em bytes, somente leitura."""
    h = hashlib.sha256()
    size = 0
    with open(path, "rb") as fh:
        while True:
            chunk = fh.read(chunk_size)
            if not chunk:
                break
            h.update(chunk)
            size += len(chunk)
    return h.hexdigest(), size


def register_evidence(store, *, tenant_id, case_id, actor, path, label, source_type,
                      origin, collector, collected_at_utc, notes="",
                      is_working_copy=False, parent_evidence_id=None) -> dict:
    store.authorize(case_id, actor, "evidence.add")
    store.get_case(tenant_id, case_id)
    if source_type not in SOURCE_TYPES:
        raise ValidationError(f"tipo de fonte invalido: {source_type}")
    if not os.path.isfile(path):
        raise ValidationError(f"arquivo de evidencia nao encontrado: {path}")
    sha, size = hash_file(path)
    collected_utc, _ = parse_timestamp(collected_at_utc, 0)
    evidence_id = store.next_evidence_id(case_id)
    record = store.insert_evidence(
        evidence_id=evidence_id, case_id=case_id, label=label, source_type=source_type,
        origin=origin, collector=collector, collected_at_utc=collected_utc, size_bytes=size,
        sha256=sha, storage_path=os.path.abspath(path), is_working_copy=is_working_copy,
        parent_evidence_id=parent_evidence_id, notes=notes, actor=actor,
    )
    store.append_custody(
        evidence_id, "registered", actor,
        reason="coleta registrada no caso",
        location=os.path.dirname(os.path.abspath(path)),
        note=f"origem={origin}; coletor={collector}; copia_de_trabalho={'sim' if is_working_copy else 'nao'}",
        hash_observed=sha,
    )
    store.record_audit(tenant_id, case_id, actor, "evidence.register", "evidence", evidence_id,
                       {"sha256": sha, "size_bytes": size, "source_type": source_type})
    return record


def verify_evidence(store, *, tenant_id, case_id, actor, evidence_id, reason="reverificacao") -> dict:
    store.authorize(case_id, actor, "evidence.verify")
    store.get_case(tenant_id, case_id)
    ev = store.get_evidence(case_id, evidence_id)
    path = ev["storage_path"]
    if not os.path.isfile(path):
        store.append_custody(evidence_id, "verify_missing", actor, reason=reason,
                             note="arquivo ausente no caminho registrado")
        store.record_audit(tenant_id, case_id, actor, "evidence.verify", "evidence", evidence_id,
                           {"result": "missing"})
        raise IntegrityError(f"arquivo da evidencia {evidence_id} ausente no caminho registrado")
    observed, size = hash_file(path)
    match = observed == ev["sha256"]
    store.append_custody(
        evidence_id, "verified_ok" if match else "verified_mismatch", actor,
        reason=reason, note=f"tamanho_observado={size}",
        hash_observed=observed,
    )
    store.record_audit(tenant_id, case_id, actor, "evidence.verify", "evidence", evidence_id,
                       {"result": "match" if match else "mismatch", "sha256_observed": observed})
    if not match:
        raise IntegrityError(
            f"hash divergente na evidencia {evidence_id}: esperado {ev['sha256']}, observado {observed}"
        )
    return {"evidence_id": evidence_id, "match": True, "sha256": observed, "size_bytes": size}


def get_custody_trail(store, *, tenant_id, case_id, actor, evidence_id):
    store.authorize(case_id, actor, "custody.read")
    store.get_case(tenant_id, case_id)
    store.get_evidence(case_id, evidence_id)
    chain_ok, broken_seq = store.verify_custody_chain(evidence_id)
    return {
        "evidence_id": evidence_id,
        "chain_valid": chain_ok,
        "broken_at_seq": broken_seq,
        "entries": store.custody_trail(evidence_id),
    }


def create_working_copy(store, *, tenant_id, case_id, actor, evidence_id, dest_dir,
                        reason="copia de trabalho para analise") -> dict:
    """Cria copia de trabalho marcada. O original permanece intocado."""
    store.authorize(case_id, actor, "evidence.working_copy")
    store.get_case(tenant_id, case_id)
    src = store.get_evidence(case_id, evidence_id)
    if src["is_working_copy"]:
        raise ValidationError("a evidencia informada ja e uma copia de trabalho")
    os.makedirs(dest_dir, exist_ok=True)
    dest = os.path.join(dest_dir, f"{evidence_id}.working{os.path.splitext(src['storage_path'])[1]}")
    shutil.copyfile(src["storage_path"], dest)
    copy_sha, copy_size = hash_file(dest)
    if copy_sha != src["sha256"]:
        os.remove(dest)
        raise IntegrityError("copia de trabalho nao confere com o hash da evidencia original")
    new_id = store.next_evidence_id(case_id)
    record = store.insert_evidence(
        evidence_id=new_id, case_id=case_id, label=f"{src['label']} (copia de trabalho)",
        source_type=src["source_type"], origin=src["origin"], collector=actor,
        collected_at_utc=src["collected_at_utc"], size_bytes=copy_size, sha256=copy_sha,
        storage_path=os.path.abspath(dest), is_working_copy=True, parent_evidence_id=evidence_id,
        notes=reason, actor=actor,
    )
    store.append_custody(new_id, "registered", actor, reason=reason,
                         location=os.path.dirname(os.path.abspath(dest)),
                         note=f"copia de trabalho da evidencia {evidence_id}", hash_observed=copy_sha)
    store.append_custody(evidence_id, "working_copy_issued", actor, reason=reason,
                         note=f"copia de trabalho emitida: {new_id}")
    store.record_audit(tenant_id, case_id, actor, "evidence.working_copy", "evidence", new_id,
                       {"parent": evidence_id})
    return record


def set_legal_hold(store, *, tenant_id, case_id, actor, reason):
    if not reason:
        raise ValidationError("legal hold exige motivo registrado")
    case = store.set_legal_hold(tenant_id, case_id, actor, True, reason)
    store.record_audit(tenant_id, case_id, actor, "case.legal_hold", "case", case_id, {"reason": reason})
    return case


def release_legal_hold(store, *, tenant_id, case_id, actor, reason):
    if not reason:
        raise ValidationError("liberacao de legal hold exige motivo registrado")
    return store.set_legal_hold(tenant_id, case_id, actor, False, reason)