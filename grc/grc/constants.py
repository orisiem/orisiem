"""Constantes compartilhadas do módulo GRC."""

MODULE_NAME = "ori_grc"
MODULE_VERSION = "1.0.0"
SCHEMA_VERSION = "1.0.0"

ROLES = {
    "admin_grc": "Administrador GRC",
    "auditor": "Auditor",
    "auditado": "Auditado",
    "leitor": "Somente leitura",
}

READ_PERMISSIONS = frozenset({
    "framework.read", "mapping.read", "control.read", "evidence.read", "test.read",
    "audit.read", "finding.read", "action.read", "risk.read", "policy.read",
    "exception.read", "kri.read", "dashboard.read", "report.read", "asset.read",
    "trail.read",
})

ROLE_PERMISSIONS = {
    "admin_grc": READ_PERMISSIONS | frozenset({
        "tenant.write", "framework.write", "mapping.write", "control.write",
        "evidence.write", "test.write", "audit.write", "audit.approve",
        "finding.write", "finding.approve", "action.write", "risk.write",
        "risk.accept", "asset.write", "policy.write", "policy.accept",
        "exception.write", "exception.approve", "kri.write", "siem.ingest",
        "snapshot.write",
    }),
    "auditor": READ_PERMISSIONS | frozenset({
        "audit.write", "finding.write", "test.write", "action.write",
    }),
    "auditado": READ_PERMISSIONS | frozenset({
        "control.write", "evidence.write", "action.write", "pbc.respond",
        "policy.accept", "exception.write",
    }),
    "leitor": READ_PERMISSIONS,
}

CONTROL_STATUS = ("implementado", "parcial", "nao_implementado", "nao_aplicavel")
CONTROL_TYPES = ("preventivo", "detectivo", "corretivo")
AUTOMATION = ("automatizado", "manual", "hibrido")
FREQUENCIES = ("continuo", "diario", "semanal", "mensal", "trimestral", "semestral", "anual")
EQUIVALENCE = ("total", "parcial", "suporte")
TEST_TYPES = ("desenho", "eficacia_operacional")
TEST_RESULTS = ("aprovado", "reprovado", "parcial")
CHECKLIST_CONCLUSIONS = ("conforme", "nao_conforme", "nao_aplicavel", "nao_testado")
PBC_STATUS = ("solicitada", "em_andamento", "atendida", "recusada")
PROGRAM_STATUS = ("planejado", "em_execucao", "em_revisao", "encerrado")
FINDING_CATEGORIES = ("nao_conformidade_maior", "nao_conformidade_menor",
                      "oportunidade_melhoria", "observacao")
SEVERITIES = ("critica", "alta", "media", "baixa")
FINDING_SOURCES = ("auditoria", "vuln_scanner", "dfir", "siem_alerta",
                   "excecao_vencida", "manual")
FINDING_STATUS = ("aberto", "em_tratamento", "aguardando_validacao", "encerrado")
ACTION_STATUS = ("nao_iniciado", "em_andamento", "concluido", "atrasado", "cancelado")
FOLLOWUP_STATUS = ("aberto", "em_andamento", "concluido", "nao_implementado")
TREATMENTS = ("mitigar", "aceitar", "transferir", "evitar")
BANDS = ("baixo", "moderado", "alto", "critico")
EXCEPTION_STATUS = ("ativa", "vencida", "encerrada")
KRI_DIRECTIONS = ("maior_melhor", "menor_melhor")
SIEM_SOURCES = ("vuln_scanner", "dfir", "siem_alerta")