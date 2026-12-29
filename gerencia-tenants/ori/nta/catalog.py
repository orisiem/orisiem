"""Catálogo dos 27 módulos do ORI em 8 disciplinas, dependências e cotas."""
from __future__ import annotations

from typing import Iterable

# --------------------------------------------------------------------------- #
# Disciplinas
# --------------------------------------------------------------------------- #
DISCIPLINAS = (
    "Plataforma",
    "Coleta e Dados",
    "Detecção e Hunting",
    "Inteligência/CTI",
    "Vulnerabilidades",
    "Resposta e Automação",
    "Governança/GRC",
    "Experiência e Relatórios",
)

# --------------------------------------------------------------------------- #
# 27 módulos
# --------------------------------------------------------------------------- #
MODULOS: dict[str, dict] = {
    # --- Plataforma (3) ---
    "PLT-CORE": {"nome": "Núcleo da Plataforma", "disciplina": "Plataforma", "deps": (), "sensivel": False},
    "PLT-NTA": {"nome": "Tenants e Acessos", "disciplina": "Plataforma", "deps": (), "sensivel": False},
    "PLT-INTEG": {"nome": "Integrações e Conectores", "disciplina": "Plataforma", "deps": ("PLT-CORE",), "sensivel": False},
    # --- Coleta e Dados (4) ---
    "COL-INGEST": {"nome": "Ingestão de Eventos", "disciplina": "Coleta e Dados", "deps": ("PLT-CORE",), "sensivel": False},
    "COL-NORM": {"nome": "Normalização e Enriquecimento", "disciplina": "Coleta e Dados", "deps": ("COL-INGEST",), "sensivel": False},
    "COL-LAKE": {"nome": "Armazenamento e Retenção", "disciplina": "Coleta e Dados", "deps": ("COL-INGEST",), "sensivel": True},
    "COL-ASSET": {"nome": "Inventário de Ativos", "disciplina": "Coleta e Dados", "deps": ("PLT-CORE",), "sensivel": False},
    # --- Detecção e Hunting (4) ---
    "DET-RULES": {"nome": "Regras de Detecção", "disciplina": "Detecção e Hunting", "deps": ("COL-NORM",), "sensivel": False},
    "DET-CORR": {"nome": "Correlação e Casos", "disciplina": "Detecção e Hunting", "deps": ("DET-RULES",), "sensivel": False},
    "DET-HUNT": {"nome": "Caça a Ameaças", "disciplina": "Detecção e Hunting", "deps": ("DET-RULES",), "sensivel": True},
    "DET-BEHAV": {"nome": "Análise Comportamental", "disciplina": "Detecção e Hunting", "deps": ("DET-RULES",), "sensivel": True},
    # --- Inteligência/CTI (3) ---
    "CTI-FEED": {"nome": "Feeds de Inteligência", "disciplina": "Inteligência/CTI", "deps": ("PLT-CORE",), "sensivel": False},
    "CTI-IOC": {"nome": "Gestão de Indicadores", "disciplina": "Inteligência/CTI", "deps": ("CTI-FEED",), "sensivel": False},
    "CTI-THREAT": {"nome": "Perfis de Ameaça", "disciplina": "Inteligência/CTI", "deps": ("CTI-IOC",), "sensivel": True},
    # --- Vulnerabilidades (3) ---
    "VUL-SCAN": {"nome": "Varredura de Vulnerabilidades", "disciplina": "Vulnerabilidades", "deps": ("COL-ASSET",), "sensivel": False},
    "VUL-PRIOR": {"nome": "Priorização por Risco", "disciplina": "Vulnerabilidades", "deps": ("VUL-SCAN",), "sensivel": False},
    "VUL-EXPO": {"nome": "Gestão de Exposição", "disciplina": "Vulnerabilidades", "deps": ("VUL-PRIOR",), "sensivel": True},
    # --- Resposta e Automação (4) ---
    "RES-PLAY": {"nome": "Orquestração de Respostas", "disciplina": "Resposta e Automação", "deps": ("DET-CORR",), "sensivel": True},
    "RES-CONTAIN": {"nome": "Contenção e Isolamento", "disciplina": "Resposta e Automação", "deps": ("RES-PLAY",), "sensivel": True},
    "RES-AUTO": {"nome": "Automações", "disciplina": "Resposta e Automação", "deps": ("RES-PLAY",), "sensivel": True},
    "RES-CASE": {"nome": "Casos e Incidentes", "disciplina": "Resposta e Automação", "deps": ("DET-CORR",), "sensivel": False},
    # --- Governança/GRC (3) ---
    "GRC-POLICY": {"nome": "Políticas e Normas", "disciplina": "Governança/GRC", "deps": ("PLT-CORE",), "sensivel": False},
    "GRC-AUDIT": {"nome": "Auditoria e Evidências", "disciplina": "Governança/GRC", "deps": ("PLT-CORE",), "sensivel": True},
    "GRC-RISK": {"nome": "Gestão de Riscos", "disciplina": "Governança/GRC", "deps": ("GRC-POLICY",), "sensivel": False},
    # --- Experiência e Relatórios (3) ---
    "EXP-DASH": {"nome": "Painéis e Visualização", "disciplina": "Experiência e Relatórios", "deps": ("PLT-CORE",), "sensivel": False},
    "EXP-REPORT": {"nome": "Relatórios e Exportação", "disciplina": "Experiência e Relatórios", "deps": ("EXP-DASH",), "sensivel": False},
    "EXP-NOTIFY": {"nome": "Notificações e Alertas", "disciplina": "Experiência e Relatórios", "deps": ("PLT-CORE",), "sensivel": False},
}

assert len(MODULOS) == 27, "O catálogo deve conter exatamente 27 módulos."

MODULOS_BASE = frozenset({"PLT-CORE", "PLT-NTA"})

#: Pacote inicial padrão de um tenant novo (fechado por dependência).
PACOTE_INICIAL = (
    "PLT-CORE", "PLT-NTA", "PLT-INTEG",
    "COL-INGEST", "COL-NORM", "COL-LAKE", "COL-ASSET",
    "DET-RULES", "DET-CORR", "DET-HUNT",
    "RES-CASE", "RES-PLAY",
    "GRC-AUDIT", "EXP-DASH", "EXP-REPORT",
)

MODULOS_SENSIVEIS = frozenset(m for m, meta in MODULOS.items() if meta["sensivel"])

# --------------------------------------------------------------------------- #
# Cotas
# --------------------------------------------------------------------------- #
METRICAS_COTA = (
    "eventos_por_segundo",
    "armazenamento_gb",
    "retencao_dias",
    "usuarios",
    "conectores",
    "execucoes_automacao",
    "chamadas_enriquecimento",
    "consultas_simultaneas",
)

COTAS_PADRAO = {
    "eventos_por_segundo": 2000,
    "armazenamento_gb": 500,
    "retencao_dias": 180,
    "usuarios": 25,
    "conectores": 10,
    "execucoes_automacao": 1000,
    "chamadas_enriquecimento": 5000,
    "consultas_simultaneas": 8,
}

#: Carência (dias) em que os dados ficam congelados após desabilitar um módulo.
CARENCIA_MODULO_DIAS = 30


def fechar_dependencias(modulos: Iterable[str]) -> list[str]:
    """Fecha o conjunto de módulos sob dependência (transitiva).

    Retorna a lista ordenada com os módulos pedidos e todas as suas dependências.
    Falha se algum módulo não existir no catálogo.
    """
    from .errors import ValidationError

    vistos: list[str] = []
    pilha = list(modulos)
    while pilha:
        mod = pilha.pop()
        if mod not in MODULOS:
            raise ValidationError(f"Módulo inexistente: {mod}.")
        if mod in vistos:
            continue
        vistos.append(mod)
        for dep in MODULOS[mod]["deps"]:
            if dep not in vistos:
                pilha.append(dep)
    return sorted(vistos)


def ordem_dependencias(modulos: Iterable[str]) -> list[str]:
    """Ordena os módulos em ordem topológica: cada dependência antes de quem depende dela.

    Percorre o fechamento transitivo dos módulos informados. Módulos inexistentes são ignorados.
    """
    ordem: list[str] = []
    vistos: set[str] = set()

    def visitar(mod: str) -> None:
        if mod in vistos or mod not in MODULOS:
            return
        for dep in MODULOS[mod]["deps"]:
            visitar(dep)
        vistos.add(mod)
        ordem.append(mod)

    for m in list(modulos):
        visitar(m)
    return ordem


def dependentes_de(modulo: str) -> list[str]:
    """Módulos que dependem direta ou indiretamente do módulo informado."""
    diretos = [m for m, meta in MODULOS.items() if modulo in meta["deps"]]
    todos: set[str] = set()
    pilha = list(diretos)
    while pilha:
        m = pilha.pop()
        if m in todos:
            continue
        todos.add(m)
        pilha.extend(x for x, meta in MODULOS.items() if m in meta["deps"])
    return sorted(todos)