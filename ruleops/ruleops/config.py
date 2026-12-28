"""Constantes de dominio do ori_ruleops."""

SEVERITIES = ("critical", "high", "medium", "low")
SEVERITY_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1}

CATEGORIES = (
    "brute_force",
    "malware",
    "exfiltration",
    "scan",
    "privilege",
    "cloud",
    "network",
    "identity",
    "generic",
)

# Campos cuja mudanca e considerada relevante e dispara nova versao de runbook.
RELEVANT_FIELDS = ("severity", "thresholds", "scope", "category")

# Tipos de evento publicados no barramento de integracao.
EVENT_TYPES = (
    "rule.enabled",
    "playbook.generated",
    "runbook.generated",
    "runbook.updated",
)

TEMPLATE_ENGINE = "ori.ruleops/templates/v1"

SLA = {
    "critical": {"triage_minutes": 5, "containment_minutes": 30, "resolution_minutes": 240},
    "high": {"triage_minutes": 15, "containment_minutes": 60, "resolution_minutes": 480},
    "medium": {"triage_minutes": 60, "containment_minutes": 240, "resolution_minutes": 1440},
    "low": {"triage_minutes": 240, "containment_minutes": 1440, "resolution_minutes": 4320},
}

NOTIFY = {
    "critical": ["soc-plantao", "soc-lider", "dono-regra", "gestor-seguranca"],
    "high": ["soc-plantao", "soc-lider", "dono-regra"],
    "medium": ["soc-fila", "dono-regra"],
    "low": ["soc-fila"],
}

ESCALATION = {
    "critical": {
        "when": "imediato, sem aguardar triagem completa",
        "who": ["soc-lider", "gestor-seguranca", "dono-regra"],
    },
    "high": {
        "when": "apos 15 minutos sem triagem ou confirmacao de verdadeiro positivo",
        "who": ["soc-lider", "dono-regra"],
    },
    "medium": {
        "when": "apos 60 minutos sem triagem ou reincidencia em 24 horas",
        "who": ["soc-lider"],
    },
    "low": {
        "when": "no fechamento do turno, quando houver duvida de interpretacao",
        "who": ["soc-lider"],
    },
}

ROLE_PERMS = {
    "viewer": {"rule:read", "doc:read", "coverage:read", "console:read"},
    "analyst": {
        "rule:read", "rule:write", "rule:enable",
        "doc:read", "coverage:read", "console:read",
    },
    "approver": {
        "rule:read", "rule:write", "rule:enable",
        "doc:read", "doc:approve", "coverage:read", "console:read",
    },
    "admin": {
        "rule:read", "rule:write", "rule:enable", "rule:enable:override",
        "doc:read", "doc:approve", "coverage:read", "console:read",
        "audit:read", "events:read",
    },
}

DEFAULT_SETTINGS = {
    "require_approval": True,
    "notify_targets": ["soc-lider", "dono-regra"],
}