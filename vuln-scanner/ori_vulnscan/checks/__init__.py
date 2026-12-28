# ori_vulnscan/checks/__init__.py
"""Registro de checks. Importa as familias para popular REGISTRY."""
from .base import (Check, CheckContext, CheckMeta, CheckResult, REGISTRY,
                   all_checks, destructive_checks, register)
from . import tls_checks        # noqa: F401
from . import version_checks    # noqa: F401
from . import eol_checks        # noqa: F401
from . import config_checks     # noqa: F401

__all__ = ["Check", "CheckContext", "CheckMeta", "CheckResult", "REGISTRY",
           "all_checks", "destructive_checks", "register"]