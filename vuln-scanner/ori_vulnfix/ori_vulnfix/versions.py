"""Comparacao de versoes normalizada para o ORI VULN REMEDIATION.

Objetivo: decidir com seguranca se uma versao instalada ainda e vulneravel
(instalada < corrigida minima) e se uma correcao e realmente superior a
versao instalada. Heuristica documentada, sem dependencia externa.

Regras de normalizacao (documentadas):
- epoca (epoch) antes de ':' tem peso maximo;
- metadados de build depois de '+' sao ignorados;
- '~' marca pre-release (ordenado antes da versao final);
- palavras de pre-release (dev, snapshot, alpha, beta, pre, rc) ordenam
  antes da versao final;
- letra colada ao numero e nivel de patch ('1.0.1f' > '1.0.1');
- 'p'/'pl' seguido de numero e nivel de patch ('8.9p1' > '8.9');
- sufixo de revisao/distro apos '-' (ex.: '7.4.33-1ubuntu1') e comparado
  em separado, com marcador estavel por palavra conhecida;
- zeros finais sao descartados ('1.0' == '1.0.0').

`version_key`/`compare` levantam `VersionError` para entrada vazia ou nula;
as decisoes de alto nivel (`is_vulnerable`, `is_fixed_after`, `in_ranges`)
devolvem `False` nesses casos, em vez de propagar a excecao.
"""
from __future__ import annotations

import re

#: Ordem de pre-release: quanto menor, mais antiga.
PRERELEASE_RANK = {
    "dev": 0, "snapshot": 0,
    "alpha": 1, "a": 1,
    "beta": 2, "b": 2,
    "pre": 3, "preview": 3,
    "rc": 4, "c": 4,
}
FINAL_RANK = 5

#: Palavras de distribuicao/revisao com marcador estavel (nao semantico do gerenciador).
DISTRO_WORDS = {
    "ubuntu": 1, "debian": 2, "deb": 2, "el": 3, "centos": 4, "fedora": 5,
    "fc": 5, "suse": 6, "bpo": 7, "security": 8, "updates": 9,
    "backports": 10, "build": 11, "dfsg": 12, "git": 13,
}

_SEPARATORS = re.compile(r"[.\-_ ]+")
_TOKENS = re.compile(r"[a-z]+|\d+")
_PRERELEASE_TAIL = re.compile(r"[a-z]+\.?\d*")


class VersionError(Exception):
    """Versao vazia ou ilegivel."""


def _split_epoch(text: str) -> tuple[int, str]:
    if ":" in text:
        head, _, rest = text.partition(":")
        if head.isdigit():
            return int(head), rest
    return 0, text


def _split_revision(text: str) -> tuple[str, str]:
    """Separa 'upstream-revisao' quando a cauda tem digito (estilo distro)."""
    if "-" not in text:
        return text, ""
    head, _, tail = text.rpartition("-")
    if not head or not tail:
        return text, ""
    if _PRERELEASE_TAIL.fullmatch(tail):
        return text, ""            # ex.: 2.4.49-beta1 -> pre-release
    return head, tail


def _parse_body(body: str) -> tuple[int, list]:
    pre_rank = FINAL_RANK
    nums: list[int] = []
    for seg in _SEPARATORS.split(body):
        if not seg:
            continue
        if seg.isdigit():
            nums.append(int(seg))
            continue
        match = re.fullmatch(r"(p|pl|patch)(\d+)", seg)
        if match:
            nums.extend([0, int(match.group(2))])
            continue
        match = re.fullmatch(r"(\d+)([a-z])(\d*)", seg)
        if match:
            nums.append(int(match.group(1)))
            letter = match.group(2)
            if letter == "p" and match.group(3):
                nums.extend([0, int(match.group(3))])
            else:
                nums.append(ord(letter) - 96)
            continue
        match = re.fullmatch(r"([a-z]+)(\d*)", seg)
        if match:
            word, number = match.group(1), match.group(2)
            if word in PRERELEASE_RANK:
                pre_rank = min(pre_rank, PRERELEASE_RANK[word])
                nums.append(int(number) if number else 0)
                continue
            if word in DISTRO_WORDS:
                nums.append(100 + DISTRO_WORDS[word])
                if number:
                    nums.append(int(number))
                continue
            pre_rank = min(pre_rank, 1)
            nums.append(int(number) if number else 0)
            continue
        nums.append(0)
    while nums and nums[-1] == 0:
        nums.pop()
    return pre_rank, nums


def _parse_revision(revision: str) -> list:
    out: list[int] = []
    for token in _TOKENS.findall(revision.lower()):
        if token.isdigit():
            out.append(int(token))
        elif token in DISTRO_WORDS:
            out.append(100 + DISTRO_WORDS[token])
        else:
            out.append(200)        # palavra desconhecida: marcador estavel
    while out and out[-1] == 0:
        out.pop()
    return out


def version_key(version: str) -> tuple:
    """Chave comparavel: (epoca, faixa_pre_release, numeros, revisao)."""
    if version is None:
        raise VersionError("versao nula")
    text = str(version).strip().lower()
    if not text:
        raise VersionError("versao vazia")
    epoch, body = _split_epoch(text)
    body = body.split("+", 1)[0].strip()
    if not body:
        raise VersionError(f"versao ilegivel: {version!r}")
    pre_rank = FINAL_RANK
    if "~" in body:
        body = body.replace("~", ".")
        pre_rank = 0
    upstream, revision = _split_revision(body)
    body_pre, nums = _parse_body(upstream)
    return (epoch, min(pre_rank, body_pre), tuple(nums),
            tuple(_parse_revision(revision)))


def compare(a: str, b: str) -> int:
    """Retorna -1 se a < b, 0 se iguais, 1 se a > b."""
    key_a, key_b = version_key(a), version_key(b)
    if key_a < key_b:
        return -1
    if key_a > key_b:
        return 1
    return 0


def is_prerelease(version: str) -> bool:
    return version_key(version)[1] < FINAL_RANK


def is_vulnerable(installed: str, fixed_min: str) -> bool:
    """True quando a versao instalada ainda e inferior a corrigida minima.

    Versao vazia ou ilegivel nao e tratada como vulneravel (False).
    """
    if not installed or not fixed_min:
        return False
    try:
        return compare(installed, fixed_min) < 0
    except VersionError:
        return False


def is_fixed_after(installed: str, fixed_min: str) -> bool:
    """True quando a versao instalada ja esta igual ou acima da corrigida."""
    if not installed or not fixed_min:
        return False
    try:
        return compare(installed, fixed_min) >= 0
    except VersionError:
        return False


def in_interval(version: str, low: str | None, high: str | None) -> bool:
    """Faixa [low, high): low inclusivo, high exclusivo."""
    if not version:
        return False
    if low and compare(version, low) < 0:
        return False
    if high and compare(version, high) >= 0:
        return False
    return True


def in_ranges(version: str, intervals) -> bool:
    for interval in intervals or []:
        low, high = (list(interval) + [None, None])[:2]
        try:
            if in_interval(version, low, high):
                return True
        except VersionError:
            continue
    return False