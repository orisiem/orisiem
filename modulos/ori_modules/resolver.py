"""(c) Resolvedor de seleção de módulos do ORI SIEM.

Fluxo (a ordem importa e todo erro é tipado):
1. Normaliza a seleção (minúsculas, sem duplicatas, sem vazios).
2. Rejeita módulo desconhecido com sugestões por proximidade.
3. Calcula o fechamento de dependências obrigatórias.
   - auto_include=True  -> inclui e reporta em `auto_included`.
   - auto_include=False -> bloqueia com MissingDependencyError listando
                           dependência ausente e quem a exige.
4. Rejeita conflitos declarados (ConflictError com o par).
5. Calcula a ordem topológica determinística. Sobra -> ciclo:
   DependencyCycleError com o caminho do ciclo.
6. Recomenda dependências opcionais que ficaram de fora (sem obrigar).
7. Avisa quando módulos de núcleo não estão no conjunto resolvido.
"""
from __future__ import annotations

import difflib
from dataclasses import dataclass, field
from typing import Dict, Iterable, List, Optional, Sequence, Set, Tuple

from .errors import (
    ConflictError,
    DependencyCycleError,
    MissingDependencyError,
    ResolutionError,
    UnknownModuleError,
)
from .graph import find_cycle, topological_order
from .manifest import ModuleManifest
from .registry import REGISTRY


@dataclass(frozen=True)
class ResolutionResult:
    """Resultado imutável de uma resolução de seleção."""

    selection: Tuple[str, ...]
    order: Tuple[str, ...]
    modules: Tuple[ModuleManifest, ...]
    auto_included: Tuple[str, ...]
    recommended: Tuple[Tuple[str, str], ...]
    warnings: Tuple[str, ...]
    totals: dict = field(default_factory=dict)

    def as_dict(self) -> dict:
        return {
            "selection": list(self.selection),
            "install_order": list(self.order),
            "auto_included": list(self.auto_included),
            "recommended": [
                {"module": modulo, "wanted_by": requerente}
                for modulo, requerente in self.recommended
            ],
            "warnings": list(self.warnings),
            "totals": dict(self.totals),
            "modules": [
                dict(m.to_dict(), install_index=indice)
                for indice, m in enumerate(self.modules, start=1)
            ],
        }


def _normalizar(selection: Iterable[str]) -> List[str]:
    saida: List[str] = []
    for item in selection or ():
        if not isinstance(item, str):
            raise ResolutionError(
                f"seleção inválida: esperado texto com id de módulo, recebido {type(item).__name__}"
            )
        chave = item.strip().lower()
        if chave and chave not in saida:
            saida.append(chave)
    return saida


def resolve(
    selection: Sequence[str],
    registry: Optional[Dict[str, ModuleManifest]] = None,
    auto_include: bool = True,
) -> ResolutionResult:
    """Resolve uma seleção e devolve a ordem de instalação."""
    registro = REGISTRY if registry is None else registry
    pedidos = _normalizar(selection)
    if not pedidos:
        raise ResolutionError("seleção de módulos vazia: informe ao menos um módulo ou um perfil")

    # -- 2. módulos desconhecidos --------------------------------------- #
    desconhecidos = [m for m in pedidos if m not in registro]
    if desconhecidos:
        sugestoes = {
            m: difflib.get_close_matches(m, sorted(registro), n=3, cutoff=0.5)
            for m in desconhecidos
        }
        raise UnknownModuleError(desconhecidos, sugestoes)

    # -- 3. fechamento de dependências obrigatórias --------------------- #
    selecionados: Set[str] = set()
    auto_incluidos: List[str] = []
    faltando: Dict[str, List[str]] = {}
    fila: List[str] = list(pedidos)

    while fila:
        atual = fila.pop(0)
        if atual in selecionados:
            continue
        selecionados.add(atual)
        manifesto = registro[atual]
        for dep in manifesto.requires:
            if dep in selecionados:
                continue
            if dep not in registro:  # defesa extra (registro já validado)
                faltando.setdefault(dep, []).append(atual)
                continue
            if auto_include:
                if dep not in pedidos and dep not in auto_incluidos:
                    auto_incluidos.append(dep)
                fila.append(dep)
            else:
                requerentes = faltando.setdefault(dep, [])
                if atual not in requerentes:
                    requerentes.append(atual)

    # dependências registradas como faltantes que acabaram selecionadas à mão
    faltando = {
        dep: sorted(set(requerentes))
        for dep, requerentes in faltando.items()
        if dep not in selecionados
    }
    if faltando:
        raise MissingDependencyError(faltando, pedidos)

    # -- 4. conflitos declarados ---------------------------------------- #
    pares = set()
    for modulo in selecionados:
        for conflito in registro[modulo].conflicts:
            if conflito in selecionados:
                pares.add(tuple(sorted((modulo, conflito))))
    if pares:
        raise ConflictError(sorted(pares))

    # -- 5. ordem topológica e ciclo ------------------------------------ #
    ordem, restantes = topological_order(selecionados, registro)
    if restantes:
        ciclo = find_cycle(restantes, registro, selecionados)
        raise DependencyCycleError(ciclo or restantes)

    # -- 6. opcionais recomendados -------------------------------------- #
    recomendados: List[Tuple[str, str]] = []
    vistos: Set[str] = set()
    for modulo in ordem:
        for opcional in registro[modulo].optional_requires:
            if opcional in registro and opcional not in selecionados and opcional not in vistos:
                vistos.add(opcional)
                recomendados.append((opcional, modulo))

    # -- 7. avisos ------------------------------------------------------ #
    avisos: List[str] = []
    nucleo_ausente = sorted(
        m.id for m in registro.values()
        if m.tier == "core" and m.id not in selecionados
    )
    if nucleo_ausente:
        avisos.append(
            "módulo(s) de núcleo não incluído(s) na seleção: " + ", ".join(nucleo_ausente)
        )

    modulos = tuple(registro[mid] for mid in ordem)
    totais = {
        "modules": len(modulos),
        "size_mb": round(sum(m.size_mb for m in modulos), 2),
        "core": sum(1 for m in modulos if m.tier == "core"),
        "optional": sum(1 for m in modulos if m.tier != "core"),
    }

    return ResolutionResult(
        selection=tuple(pedidos),
        order=tuple(ordem),
        modules=modulos,
        auto_included=tuple(auto_incluidos),
        recommended=tuple(recomendados),
        warnings=tuple(avisos),
        totals=totais,
    )


def validate_selection(
    selection: Sequence[str],
    registry: Optional[Dict[str, ModuleManifest]] = None,
    auto_include: bool = True,
) -> dict:
    """Valida sem levantar exceção. Devolve dict {'ok', 'type', 'message', 'result'}."""
    try:
        resultado = resolve(selection, registry=registry, auto_include=auto_include)
    except ResolutionError as erro:
        return {
            "ok": False,
            "type": type(erro).__name__,
            "message": str(erro),
            "result": None,
        }
    return {"ok": True, "type": None, "message": "seleção válida", "result": resultado}