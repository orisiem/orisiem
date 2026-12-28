"""ori_sync — camada de integracao e sincronia entre modulos do ORI SIEM."""
from .api import OriSync
from .erros import (
    ContextoAusente,
    ContextoInvalido,
    ErroChaveSemTenant,
    ErroSync,
    EsquemaInvalido,
    ViolacaoIsolamento,
)
from .tenant import IAM, TenantContext

__all__ = [
    "OriSync", "IAM", "TenantContext", "ErroSync", "ContextoAusente",
    "ContextoInvalido", "ViolacaoIsolamento", "EsquemaInvalido", "ErroChaveSemTenant",
]
__version__ = "1.0.0"