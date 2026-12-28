"""(b) Registro único dos módulos REAIS do ORI SIEM (22 módulos).

Este registro é a fonte de verdade para o instalador seletivo. Ele valida
integridade referencial na construção (dependência inexistente, conflito não
simétrico, id duplicado) e NÃO rejeita ciclos globalmente: ciclos são
detectados no momento da resolução, por seleção, com mensagem apontando o
caminho exato do ciclo.
"""
from __future__ import annotations

from typing import Dict, Iterable, List, Optional

from .errors import RegistryError, UnknownModuleError
from .graph import find_cycle
from .manifest import ModuleManifest

_RAW_MODULES: List[dict] = [
    # ----------------------------- núcleo ----------------------------- #
    dict(
        id="nucleo", name="Núcleo de Ingestão e Detecção",
        description="Pipeline de ingestão, normalização canônica e motor de detecção base.",
        version="1.15.0", category="core",
        requires=(), optional_requires=(), conflicts=(),
        size_mb=120.0, tier="core", tags=("ingestao", "normalizacao", "deteccao"),
    ),
    dict(
        id="camadas-dados", name="Camadas de Dados (hot/cold/frozen)",
        description="Camadas de armazenamento hot, cold e frozen com política de retenção.",
        version="1.9.0", category="dados",
        requires=("nucleo",), optional_requires=(), conflicts=(),
        size_mb=80.0, tier="core", tags=("dados", "retencao", "storage"),
    ),
    dict(
        id="iam-multitenant", name="IAM Multi-tenant",
        description="Autenticação, autorização, papéis, sessão e isolamento por tenant.",
        version="1.7.0", category="core",
        requires=("nucleo",), optional_requires=(), conflicts=(),
        size_mb=35.0, tier="core", tags=("iam", "multi-tenant", "seguranca"),
    ),
    # ---------------------------- inteligência ------------------------ #
    dict(
        id="cti", name="CTI — Inteligência de Ameaças",
        description="Base de indicadores, correlação de ameaças e enriquecimento de eventos.",
        version="1.11.0", category="inteligencia",
        requires=("nucleo", "camadas-dados"), optional_requires=(), conflicts=(),
        size_mb=90.0, tier="opcional", tags=("cti", "ioc", "enriquecimento"),
    ),
    dict(
        id="feeds-cti", name="Feeds CTI",
        description="Coleta e sincronização de feeds externos que alimentam o módulo CTI.",
        version="1.6.0", category="inteligencia",
        requires=("cti",), optional_requires=("discover-oriql",), conflicts=(),
        size_mb=45.0, tier="opcional", tags=("feeds", "cti", "integracao"),
    ),
    dict(
        id="risco-entidade", name="Risco por Entidade",
        description="Pontuação de risco de entidades (ativos, usuários, endereços) por comportamento.",
        version="1.2.0", category="inteligencia",
        requires=("nucleo", "camadas-dados"),
        optional_requires=("cti", "discover-oriql"), conflicts=(),
        size_mb=50.0, tier="opcional", tags=("risco", "entidade", "score"),
    ),
    # ------------------------------ detecção -------------------------- #
    dict(
        id="regras-deteccao", name="Regras de Detecção",
        description="Motor de regras, catálogo de detecções e correlação por técnica MITRE.",
        version="1.13.0", category="deteccao",
        requires=("nucleo", "camadas-dados"), optional_requires=(), conflicts=(),
        size_mb=60.0, tier="opcional", tags=("regras", "deteccao", "mitre"),
    ),
    dict(
        id="rca", name="RCA — Análise de Causa Raiz",
        description="Análise de causa raiz sobre incidentes e alertas correlacionados.",
        version="1.3.0", category="deteccao",
        requires=("nucleo", "regras-deteccao"), optional_requires=("cti",), conflicts=(),
        size_mb=55.0, tier="opcional", tags=("rca", "incidente", "correlacao"),
    ),
    # --------------------------- dados / busca ------------------------ #
    dict(
        id="discover-oriql", name="Discover / ORIQL",
        description="Linguagem e motor de busca ORIQL sobre eventos e entidades.",
        version="1.7.0", category="dados",
        requires=("nucleo", "camadas-dados"),
        optional_requires=("regras-deteccao",), conflicts=(),
        size_mb=65.0, tier="opcional", tags=("busca", "oriql", "query"),
    ),
    # ------------------------------ interface ------------------------- #
    dict(
        id="console-dashboards", name="Console e Dashboards",
        description="Console operacional, painéis, visualizações e visão por tenant.",
        version="1.8.0", category="interface",
        requires=("nucleo", "iam-multitenant"),
        optional_requires=("relatorios", "risco-entidade"), conflicts=(),
        size_mb=75.0, tier="opcional", tags=("console", "dashboard", "ui"),
    ),
    dict(
        id="relatorios", name="Relatórios",
        description="Relatórios operacionais e executivos, agendados e sob demanda.",
        version="1.5.0", category="interface",
        requires=("nucleo",), optional_requires=("console-dashboards", "exportacao"), conflicts=(),
        size_mb=40.0, tier="opcional", tags=("relatorios", "exportacao", "pdf"),
    ),
    # ------------------------------ operação -------------------------- #
    dict(
        id="observabilidade", name="Observabilidade",
        description="Métricas, logs e rastreabilidade do próprio ORI SIEM.",
        version="1.4.0", category="operacao",
        requires=("nucleo",), optional_requires=(), conflicts=(),
        size_mb=70.0, tier="opcional", tags=("observabilidade", "metricas", "logs"),
    ),
    dict(
        id="agente-ori", name="Agente ORI (coleta)",
        description="Agente de coleta em endpoints: envio de eventos, inventário e telemetria.",
        version="1.10.0", category="operacao",
        requires=("nucleo",), optional_requires=("observabilidade",), conflicts=(),
        size_mb=85.0, tier="opcional", tags=("agente", "coleta", "endpoint"),
    ),
    dict(
        id="nuvem-escala", name="Nuvem e Escala (cloud scaling)",
        description="Elasticidade horizontal, balanceamento e expansão de camadas de dados.",
        version="1.5.0", category="operacao",
        requires=("nucleo", "camadas-dados"),
        optional_requires=("observabilidade",), conflicts=(),
        size_mb=130.0, tier="opcional", tags=("escala", "nuvem", "cluster"),
    ),
    dict(
        id="descoberta-deploy", name="Descoberta e Deploy",
        description="Descoberta de ativos e distribuição automatizada de componentes do agente.",
        version="1.1.0", category="operacao",
        requires=("nucleo", "agente-ori"),
        optional_requires=("nuvem-escala",), conflicts=(),
        size_mb=70.0, tier="opcional", tags=("descoberta", "deploy", "ativos"),
    ),
    dict(
        id="auto-update", name="Atualização Automática",
        description="Canal de atualização versionada dos componentes do ORI e do agente.",
        version="1.0.0", category="operacao",
        requires=("nucleo", "agente-ori"),
        optional_requires=("observabilidade",), conflicts=(),
        size_mb=25.0, tier="opcional", tags=("update", "versao", "agente"),
    ),
    # ------------------------------ resposta -------------------------- #
    dict(
        id="vuln-scanner", name="Scanner de Vulnerabilidades",
        description="Varredura de vulnerabilidades em ativos e correlação com o inventário do agente.",
        version="1.6.0", category="resposta",
        requires=("nucleo", "agente-ori"), optional_requires=(), conflicts=(),
        size_mb=95.0, tier="opcional", tags=("vulnerabilidade", "scanner", "cve"),
    ),
    dict(
        id="vuln-fix", name="Remediação de Vulnerabilidades",
        description="Remediação assistida: plano de correção, aplicação controlada e revalidação.",
        version="1.1.0", category="resposta",
        requires=("vuln-scanner", "agente-ori"), optional_requires=(), conflicts=(),
        size_mb=60.0, tier="opcional", tags=("remediacao", "fix", "vulnerabilidade"),
    ),
    dict(
        id="drp-takedown", name="DRP / Takedown",
        description="Proteção de marca e resposta: detecção de abusos digitais e takedown.",
        version="1.0.0", category="resposta",
        requires=("cti", "discover-oriql"), optional_requires=(), conflicts=(),
        size_mb=55.0, tier="opcional", tags=("drp", "takedown", "marca"),
    ),
    dict(
        id="dfir", name="DFIR — Resposta a Incidentes",
        description="Coleta forense, linha do tempo, aquisição de evidências e resposta a incidentes.",
        version="1.2.0", category="resposta",
        requires=("nucleo", "camadas-dados"), optional_requires=(), conflicts=(),
        size_mb=110.0, tier="opcional", tags=("dfir", "forense", "evidencias"),
    ),
    # ----------------------------- integrações ------------------------ #
    dict(
        id="exportacao", name="Exportação",
        description="Exportação de eventos, relatórios e indicadores para destinos externos.",
        version="1.3.0", category="integracoes",
        requires=("nucleo",), optional_requires=("relatorios",), conflicts=(),
        size_mb=30.0, tier="opcional", tags=("exportacao", "integracao", "siem"),
    ),
    dict(
        id="automacao-n8n", name="Automação (n8n)",
        description="Orquestração de automações de resposta e playbooks via fluxos n8n.",
        version="1.9.0", category="integracoes",
        requires=("nucleo",),
        optional_requires=("regras-deteccao", "exportacao"), conflicts=(),
        size_mb=35.0, tier="opcional", tags=("automacao", "n8n", "playbook"),
    ),
    # --------------------- rodada 4 (2026-12-27) ---------------------- #
    dict(
        id="cti-pro", name="CTI Pro",
        description="Inteligencia de ameacas completa: indicadores, atores, campanhas, cobertura e compartilhamento com TLP.",
        version="1.0.0", category="inteligencia",
        requires=("nucleo", "feeds-cti"), optional_requires=(), conflicts=(),
        size_mb=40.0, tier="opcional", tags=("cti", "indicadores", "tlp"),
    ),
    dict(
        id="grc", name="GRC",
        description="Governanca, risco e conformidade: catalogos normativos, mapeamento cruzado, auditorias e riscos.",
        version="1.0.0", category="operacao",
        requires=("nucleo",), optional_requires=("vuln-scanner", "dfir"), conflicts=(),
        size_mb=45.0, tier="opcional", tags=("grc", "auditoria", "conformidade"),
    ),
    dict(
        id="integracao", name="Integracao e Sincronia",
        description="Barramento interno entre modulos com contexto de tenant assinado e blindagem contra vazamento entre tenants.",
        version="1.0.0", category="core",
        requires=("nucleo",), optional_requires=(), conflicts=(),
        size_mb=25.0, tier="core", tags=("sincronia", "barramento", "tenant"),
    ),
    dict(
        id="ruleops", name="Regra, Playbook e Runbook",
        description="Ao habilitar uma regra, gera automaticamente o playbook de resposta e o runbook operacional.",
        version="1.0.0", category="operacao",
        requires=("nucleo", "regras-deteccao"), optional_requires=(), conflicts=(),
        size_mb=20.0, tier="opcional", tags=("playbook", "runbook", "regras"),
    ),
    dict(
        id="atualizacoes", name="Atualizacoes do SIEM",
        description="Verificacao e instalacao de versoes com snapshot obrigatorio, relatorio final e rollback automatico.",
        version="1.0.0", category="operacao",
        requires=("nucleo",), optional_requires=("auto-update",), conflicts=(),
        size_mb=30.0, tier="opcional", tags=("update", "versao", "rollback"),
    ),
]


def build_registry(manifests: Iterable[ModuleManifest]) -> Dict[str, ModuleManifest]:
    """Monta e valida um registro a partir de manifestos."""
    registro: Dict[str, ModuleManifest] = {}
    for manifesto in manifests:
        if manifesto.id in registro:
            raise RegistryError(f"módulo duplicado no registro: '{manifesto.id}'")
        registro[manifesto.id] = manifesto
    validate_registry(registro)
    return registro


def validate_registry(registry: Dict[str, ModuleManifest]) -> None:
    """Valida integridade referencial e simetria de conflitos."""
    if not registry:
        raise RegistryError("registro de módulos vazio")
    if not any(m.tier == "core" for m in registry.values()):
        raise RegistryError("registro sem nenhum módulo de núcleo (tier='core')")
    for manifesto in registry.values():
        for dep in manifesto.requires:
            if dep not in registry:
                raise RegistryError(
                    f"'{manifesto.id}' depende de '{dep}', que não existe no registro"
                )
        for dep in manifesto.optional_requires:
            if dep not in registry:
                raise RegistryError(
                    f"'{manifesto.id}' sugere '{dep}' (opcional), que não existe no registro"
                )
        for conflito in manifesto.conflicts:
            if conflito not in registry:
                raise RegistryError(
                    f"'{manifesto.id}' declara conflito com '{conflito}', inexistente no registro"
                )
            if manifesto.id not in registry[conflito].conflicts:
                raise RegistryError(
                    f"conflito não simétrico: '{manifesto.id}' -> '{conflito}' "
                    f"sem contrapartida"
                )


REGISTRY: Dict[str, ModuleManifest] = build_registry(
    ModuleManifest(**dados) for dados in _RAW_MODULES
)


def list_modules(
    registry: Optional[Dict[str, ModuleManifest]] = None,
    category: Optional[str] = None,
    tier: Optional[str] = None,
) -> List[ModuleManifest]:
    registro = REGISTRY if registry is None else registry
    itens = sorted(registro.values(), key=lambda m: m.id)
    if category:
        itens = [m for m in itens if m.category == category]
    if tier:
        itens = [m for m in itens if m.tier == tier]
    return itens


def get_module(
    module_id: str, registry: Optional[Dict[str, ModuleManifest]] = None
) -> ModuleManifest:
    import difflib

    registro = REGISTRY if registry is None else registry
    chave = str(module_id).strip().lower()
    if chave in registro:
        return registro[chave]
    sugestoes = difflib.get_close_matches(chave, sorted(registro), n=3, cutoff=0.5)
    raise UnknownModuleError((chave,), {chave: sugestoes})


def registry_has_cycle(registry: Optional[Dict[str, ModuleManifest]] = None) -> bool:
    registro = REGISTRY if registry is None else registry
    return bool(find_cycle(set(registro), registro))

# --------------------------------------------------------------- #
# Disciplinas (agrupamento por associacao de servicos, 2026-12-27) #
# --------------------------------------------------------------- #
# Decisao do dono: 27 modulos sao demais para administrar um a um.
# Cada modulo pertence a UMA disciplina; a administracao (instalacao,
# relatorios e console) passa a operar por disciplina.
DISCIPLINES: Dict[str, tuple] = {
    "plataforma": ("nucleo", "integracao", "observabilidade", "nuvem-escala", "auto-update", "atualizacoes"),
    "coleta-dados": ("agente-ori", "camadas-dados", "descoberta-deploy"),
    "deteccao-hunting": ("regras-deteccao", "discover-oriql", "rca", "risco-entidade"),
    "inteligencia-cti": ("cti", "cti-pro", "feeds-cti"),
    "vulnerabilidades": ("vuln-scanner", "vuln-fix"),
    "resposta-automacao": ("dfir", "drp-takedown", "ruleops", "automacao-n8n", "exportacao"),
    "governanca-grc": ("grc", "iam-multitenant"),
    "experiencia-relatorios": ("console-dashboards", "relatorios"),
}

DISCIPLINE_NAMES: Dict[str, str] = {
    "plataforma": "Plataforma",
    "coleta-dados": "Coleta e Dados",
    "deteccao-hunting": "Deteccao e Hunting",
    "inteligencia-cti": "Inteligencia (CTI)",
    "vulnerabilidades": "Vulnerabilidades",
    "resposta-automacao": "Resposta e Automacao",
    "governanca-grc": "Governanca, Risco e Conformidade",
    "experiencia-relatorios": "Experiencia e Relatorios",
}


def discipline_of(module_id: str) -> str:
    """Retorna a disciplina de um modulo (KeyError se desconhecido)."""
    for disc, modules in DISCIPLINES.items():
        if module_id in modules:
            return disc
    raise KeyError(module_id)


def modules_of_discipline(discipline: str) -> tuple:
    """Modulos de uma disciplina, na ordem declarada."""
    return DISCIPLINES[discipline]


def list_disciplines() -> tuple:
    """Ids das disciplinas, na ordem declarada."""
    return tuple(DISCIPLINES.keys())


# Perfil de seguranca por disciplina (melhores praticas, 2026-12-27):
# segregacao de funcoes (quem detecta nao aprova a propria resposta),
# menor privilegio, raio de impacto contido e plano de administracao
# separado do plano de dados.
DISCIPLINE_SECURITY: Dict[str, dict] = {
    # Decisao do dono (2026-12-27): o agrupamento e ORGANIZACIONAL.
    # A mesma pessoa pode executar TODAS as tarefas, sem restricao por
    # disciplina. As salvaguardas abaixo sao de seguranca operacional
    # (nao de segregacao de pessoas): confirmacao + auditoria em acao
    # destrutiva, dry-run por padrao, menor privilegio tecnico por
    # servico e isolamento de tenants. Segregacao de funcoes entre
    # pessoas existe como politica OPCIONAL para clientes enterprise.
    "plataforma": {
        "privilegio": "sistema",
        "dados": ("telemetria", "configuracao"),
        "salvaguardas": ("auditoria-total", "mudanca-versionada"),
        "nota": "Servicos de sistema; operacao livre para o operador autorizado, tudo auditado.",
    },
    "coleta-dados": {
        "privilegio": "coleta",
        "dados": ("eventos-brutos",),
        "salvaguardas": ("integridade-hash", "somente-escrita-bruta"),
        "nota": "Coleta e ingestao; servico tecnicamente limitado a escrever eventos brutos.",
    },
    "deteccao-hunting": {
        "privilegio": "analise",
        "dados": ("eventos", "alertas"),
        "salvaguardas": ("consultas-auditadas",),
        "nota": "Deteccao, correlacao e hunting; o analista tambem opera as demais disciplinas.",
    },
    "inteligencia-cti": {
        "privilegio": "analise",
        "dados": ("indicadores", "inteligencia"),
        "salvaguardas": ("proveniencias-e-tlp", "ttl-e-confianca"),
        "nota": "Inteligencia com proveniencia obrigatoria e respeito ao TLP no compartilhamento.",
    },
    "vulnerabilidades": {
        "privilegio": "varredura",
        "dados": ("ativos", "vulnerabilidades"),
        "salvaguardas": ("varredura-autorizada", "correcao-com-snapshot"),
        "nota": "Scanner e remediacao assistida com snapshot e reteste de confirmacao.",
    },
    "resposta-automacao": {
        "privilegio": "resposta",
        "dados": ("alertas", "casos", "evidencias"),
        "salvaguardas": ("dry-run-padrao", "destrutiva-com-confirmacao-e-auditoria"),
        "nota": "Resposta e automacao; acao destrutiva pede confirmacao explicita e fica auditada.",
    },
    "governanca-grc": {
        "privilegio": "governanca",
        "dados": ("politicas", "auditoria", "riscos"),
        "salvaguardas": ("trilha-imutavel", "evidencia-com-hash"),
        "nota": "GRC e IAM; trilhas imutaveis e evidencias com hash.",
    },
    "experiencia-relatorios": {
        "privilegio": "leitura",
        "dados": ("visoes", "relatorios"),
        "salvaguardas": ("somente-leitura-na-interface",),
        "nota": "Console e relatorios leem por API autenticada; escrita so pelos servicos donos dos dados.",
    },
}


def security_of_discipline(discipline: str) -> dict:
    """Perfil de seguranca de uma disciplina."""
    return DISCIPLINE_SECURITY[discipline]
