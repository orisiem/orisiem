"""Cofre de referencias de credencial.

Regra dura: o ORI VULN REMEDIATION NUNCA grava segredo em claro no banco nem
em relatorio. Guardamos apenas a referencia (`env:NOME` ou `file:/caminho`) e
resolvemos em memoria no momento do uso, exclusivamente pelo adaptador de
execucao do ORI AGENT.
"""
from __future__ import annotations

import os
import stat

SUPPORTED_PREFIXES = ("env:", "file:")


class VaultError(Exception):
    pass


def validate_ref(ref: str) -> str:
    if not isinstance(ref, str) or not ref.strip():
        raise VaultError("referencia de credencial vazia")
    if ref.startswith(("inline:", "plain:", "texto:", "senha:")):
        raise VaultError(
            "segredo em claro e proibido; use env:NOME ou file:/caminho")
    if not ref.startswith(SUPPORTED_PREFIXES):
        raise VaultError("formato invalido; use env:NOME ou file:/caminho")
    return ref


def resolve(ref: str) -> str:
    validate_ref(ref)
    if ref.startswith("env:"):
        name = ref[4:]
        if not name:
            raise VaultError("nome de variavel vazio")
        value = os.environ.get(name)
        if not value:
            raise VaultError(f"variavel de ambiente {name} nao definida")
        return value
    path = ref[5:]
    if not os.path.isfile(path):
        raise VaultError(f"arquivo de segredo inexistente: {path}")
    mode = os.stat(path).st_mode
    if mode & (stat.S_IRGRP | stat.S_IROTH):
        raise VaultError(
            "arquivo de segredo legivel por grupo/outros (use chmod 600)")
    with open(path, "r", encoding="utf-8") as fh:
        value = fh.read().strip()
    if not value:
        raise VaultError("arquivo de segredo vazio")
    return value


def masked() -> str:
    """Representacao segura para log e relatorio."""
    return "********"