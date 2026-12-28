"""Exceções do domínio GRC."""


class GrcError(Exception):
    """Erro base do módulo GRC."""


class PermissionDenied(GrcError):
    """Papel sem permissão para a operação."""


class ValidationError(GrcError):
    """Dados inválidos para a operação."""


class NotFound(GrcError):
    """Registro inexistente ou fora do tenant."""


class SegregationError(GrcError):
    """Violação de segregação de funções."""