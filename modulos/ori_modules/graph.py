"""Utilitários de grafo para o resolvedor de módulos do ORI SIEM."""
from __future__ import annotations

from typing import Dict, Iterable, List, Optional, Tuple

from .manifest import CATEGORY_ORDER, ModuleManifest


def priority_key(manifest: ModuleManifest) -> Tuple[int, int, str]:
    """Critério estável de desempate da ordem de instalação.

    1) módulos de núcleo primeiro; 2) ordem da categoria; 3) id alfabético.
    Garante a mesma ordem para a mesma seleção, independente da ordem de entrada.
    """
    return (
        0 if manifest.tier == "core" else 1,
        CATEGORY_ORDER.get(manifest.category, len(CATEGORY_ORDER)),
        manifest.id,
    )


def topological_order(
    nodes: Iterable[str], registry: Dict[str, ModuleManifest]
) -> Tuple[List[str], List[str]]:
    """Ordenação de Kahn, determinística.

    Retorna (ordem, restantes). Se len(restantes) > 0 existe ciclo.
    """
    conjunto = set(nodes)
    grau_entrada = {n: 0 for n in conjunto}
    dependentes: Dict[str, List[str]] = {n: [] for n in conjunto}
    for no in conjunto:
        for dep in registry[no].requires:
            if dep in conjunto:
                grau_entrada[no] += 1
                dependentes[dep].append(no)

    prontos = sorted(
        (n for n in conjunto if grau_entrada[n] == 0),
        key=lambda n: priority_key(registry[n]),
    )
    ordem: List[str] = []
    while prontos:
        atual = prontos.pop(0)
        ordem.append(atual)
        for dependente in dependentes[atual]:
            grau_entrada[dependente] -= 1
            if grau_entrada[dependente] == 0:
                prontos.append(dependente)
        prontos.sort(key=lambda n: priority_key(registry[n]))

    restantes = sorted(conjunto.difference(ordem))
    return ordem, restantes


def find_cycle(
    nodes: Iterable[str],
    registry: Dict[str, ModuleManifest],
    allowed: Optional[Iterable[str]] = None,
) -> List[str]:
    """Busca um ciclo via DFS com cores. Retorna o caminho do ciclo ou lista vazia."""
    candidatos = set(nodes)
    escopo = candidatos if allowed is None else candidatos.intersection(allowed)
    color: Dict[str, int] = {}
    caminho: List[str] = []

    def visitar(no: str) -> Optional[List[str]]:
        color[no] = 1
        caminho.append(no)
        for dep in registry[no].requires:
            if dep not in escopo:
                continue
            if color.get(dep) == 1:
                inicio = caminho.index(dep)
                return caminho[inicio:] + [dep]
            if color.get(dep, 0) == 0:
                achado = visitar(dep)
                if achado:
                    return achado
        caminho.pop()
        color[no] = 2
        return None

    for no in sorted(candidatos):
        if color.get(no, 0) == 0:
            achado = visitar(no)
            if achado:
                return achado
    return []