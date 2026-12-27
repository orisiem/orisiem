"""Pacote de Análise de Causa Raiz (RCA) do ORI SIEM — implementação original."""
from .engine import RCAEngine  # noqa: F401

__version__ = "1.0.0"
__all__ = ["RCAEngine", "__version__"]
