# ori_feeds/__init__.py
"""ORI FEEDS — catálogo curado e conectores leves de CTI para o ORI SIEM.

Pacote autônomo, apenas Python stdlib. Integra-se ao módulo CTI existente
usando a mesma tabela e o mesmo modelo canônico de indicador.
"""
from __future__ import annotations

__version__ = "1.0.0"
__all__ = [
    "catalog", "cli", "config", "connectors", "governance", "httpc",
    "models", "quality", "store", "sync", "__version__",
]


def version() -> str:
    return __version__