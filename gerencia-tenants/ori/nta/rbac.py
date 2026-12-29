"""RBAC do NTA: papéis-base e permissões granulares (módulo, ação)."""
from __future__ import annotations

from .catalog import MODULOS

ACOES = ("ver", "criar", "editar", "executar", "aprovar", "exportar", "administrar")

#: Ações de alto impacto. Exigem desenho do dono (blindagem) além do RBAC.
ACOES_DESTRUTIVAS = frozenset({"excluir", "exportar", "copiar_em_massa", "purgar"})

MODULOS_TODOS = tuple(MODULOS.keys())


def _p(acoes, modulos) -> set:
    return {(m, a) for m in modulos for a in acoes}


#: Papel platform_admin NÃO recebe permissão de módulo: ele não lê dado de cliente.
PERMISSOES_POR_PAPEL: dict[str, set] = {
    "platform_admin": set(),

    "tenant_admin": _p(ACOES, MODULOS_TODOS),

    "soc_manager": _p(
        ("ver", "criar", "editar", "executar", "aprovar"),
        [m for m in MODULOS_TODOS if m != "PLT-NTA"],
    ),

    "analista_n1": (
        _p(("ver",), ["DET-RULES", "DET-CORR", "COL-NORM", "COL-ASSET", "EXP-DASH", "CTI-IOC"])
        | _p(("ver", "criar"), ["RES-CASE"])
    ),

    "analista_n2": (
        _p(("ver",), ["DET-RULES", "DET-HUNT", "COL-NORM", "COL-ASSET", "EXP-DASH", "CTI-IOC", "VUL-PRIOR"])
        | _p(("ver", "criar", "editar"), ["DET-CORR", "RES-CASE"])
        | _p(("ver", "executar"), ["RES-PLAY"])
    ),

    "analista_n3": (
        _p(("ver", "criar", "editar", "executar"), ["DET-RULES", "DET-CORR", "DET-HUNT", "RES-CASE"])
        | _p(("ver", "executar"), ["RES-PLAY", "RES-CONTAIN"])
        | _p(("ver",), ["COL-NORM", "COL-ASSET", "EXP-DASH", "EXP-REPORT", "CTI-IOC", "VUL-PRIOR"])
    ),

    "cti": (
        _p(("ver", "criar", "editar"), ["CTI-FEED", "CTI-IOC", "CTI-THREAT"])
        | _p(("ver",), ["COL-NORM", "DET-HUNT", "EXP-DASH"])
    ),

    "auditor": _p(("ver",), MODULOS_TODOS),

    "cliente_leitura": (
        _p(("ver",), ["EXP-DASH", "EXP-REPORT", "RES-CASE", "GRC-AUDIT"])
        | _p(("ver",), ["DET-CORR"])
    ),

    "ingestao": _p(("criar", "executar"), ["COL-INGEST"]),
}

#: Papéis que podem ser atribuídos a um usuário de tenant (platform_admin nunca).
PAPEIS_DE_TENANT = tuple(p for p in PERMISSOES_POR_PAPEL if p != "platform_admin")

#: Papéis que podem revisar acessos de terceiros.
PAPEIS_REVISORES = ("tenant_admin", "soc_manager", "auditor")


def permissoes_do_papel(papel: str) -> set:
    return set(PERMISSOES_POR_PAPEL.get(papel, set()))


def papel_permite(papel: str, modulo: str, acao: str) -> bool:
    return (modulo, acao) in PERMISSOES_POR_PAPEL.get(papel, set())


def papel_e_privilegiado(papel: str) -> bool:
    return any(a in ("administrar", "exportar", "aprovar") for _, a in PERMISSOES_POR_PAPEL.get(papel, set()))