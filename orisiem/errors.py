"""Excecoes do ORI SIEM. Todas derivam de OriError."""


class OriError(Exception):
    """Base de todas as excecoes do nucleo."""


class ConfigError(OriError):
    """Configuracao invalida."""


class ParseError(OriError):
    """Registro de entrada nao pode ser interpretado."""


class RuleError(OriError):
    """Regra de deteccao invalida."""


class ConnectorError(OriError):
    """Acao de saida recusada ou falhou."""


class AuthorizationError(OriError):
    """Acesso negado por RBAC/ABAC."""


class TenantViolation(OriError):
    """Tentativa de cruzar fronteira de tenant."""
