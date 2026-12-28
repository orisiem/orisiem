# ori_drp/errors.py
"""Exceções do módulo ORI DRP & TAKEDOWN."""


class DrpError(Exception):
    """Erro base do módulo."""


class NotFoundError(DrpError):
    """Entidade não encontrada (ou de outro tenant)."""


class DuplicateError(DrpError):
    """Registro duplicado."""


class ValidationError(DrpError):
    """Dado de entrada inválido."""


class WorkflowError(DrpError):
    """Transição de estado inválida para o caso de takedown."""


class GovernanceError(DrpError):
    """Violação de regra de governança (aprovação, segregação, LGPD)."""