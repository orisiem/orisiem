"""ORI AGENT — agente universal único do ORI SIEM.

Pacote de referência em biblioteca padrão do Python 3.11+.
Nenhuma dependência de terceiros. Nenhum nome de fabricante.
"""

from .version import AGENT_VERSION, BUILD_DATE, PROTOCOL, SCHEMA

__all__ = ["AGENT_VERSION", "BUILD_DATE", "PROTOCOL", "SCHEMA"]
__version__ = AGENT_VERSION