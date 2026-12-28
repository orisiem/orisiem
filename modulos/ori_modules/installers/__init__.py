"""Instaladores do ORI SIEM: completo, seletivo, silencioso e assistente gráfico."""
from .common import (
    SERVICE_NAME,
    SERVICE_USER,
    WINDOWS_SERVICE_NAME,
    InstallCancelled,
    InstallPaths,
    InstallRequest,
    JobStore,
    PipelineResult,
    default_root,
    run_install,
    uninstall,
)

__all__ = [
    "SERVICE_NAME", "WINDOWS_SERVICE_NAME", "SERVICE_USER",
    "InstallRequest", "InstallPaths", "InstallCancelled", "PipelineResult",
    "JobStore", "run_install", "uninstall", "default_root",
]