# ori_dfir/rbac.py
"""RBAC por caso. Papeis: perito responsavel, analista, revisor, somente leitura."""

ROLE_PERMISSIONS = {
    "lead_examiner": {"*"},
    "analyst": {
        "case.read", "evidence.read", "evidence.add", "evidence.verify",
        "evidence.working_copy", "custody.read", "acquisition.plan", "parse.run",
        "timeline.read", "ioc.read", "ioc.extract", "ioc.export", "finding.create",
        "finding.read", "annotation.create", "report.draft", "report.read", "audit.read",
    },
    "reviewer": {
        "case.read", "evidence.read", "custody.read", "timeline.read", "ioc.read",
        "finding.read", "finding.review", "annotation.create", "report.read",
        "report.approve", "report.issue", "audit.read",
    },
    "readonly": {
        "case.read", "evidence.read", "custody.read", "timeline.read", "ioc.read",
        "finding.read", "report.read", "audit.read",
    },
}


def role_allows(role: str, permission: str) -> bool:
    perms = ROLE_PERMISSIONS.get(role)
    if not perms:
        return False
    return "*" in perms or permission in perms