"""Configuração e política de governança da exportação.

Todo limite pode ser sobrescrito por variável de ambiente (prefixo
ORI_EXPORT_) ou por instância de ExportPolicy passada ao ExportService.
"""
from __future__ import annotations

import os

ROLE_LEVELS = {
    "viewer": 10,
    "analyst": 20,
    "responder": 30,
    "auditor": 40,
    "lead": 40,
    "admin": 50,
}

CONTEXT_MIN_ROLE = {
    "search": "analyst",
    "dashboard": "viewer",
    "widget": "viewer",
    "alerts": "viewer",
    "cases": "viewer",
    "audit": "auditor",
    "assets": "viewer",
    "report": "analyst",
}


def _env_int(name: str, default: int) -> int:
    raw = os.environ.get(name)
    if raw is None or raw == "":
        return default
    try:
        return int(raw)
    except ValueError:
        return default


class ExportPolicy:
    """Parâmetros de governança aplicados a TODA exportação."""

    def __init__(self, **overrides):
        # Teto de linhas por exportação síncrona (troca para job assíncrono).
        self.async_threshold_rows = _env_int("ORI_EXPORT_ASYNC_THRESHOLD", 5000)
        # Teto duro: acima disso a exportação é recusada.
        self.max_export_rows = _env_int("ORI_EXPORT_MAX_ROWS", 250000)
        # Teto de bytes de uma resposta síncrona; acima vira job já processado.
        self.max_sync_bytes = _env_int("ORI_EXPORT_MAX_SYNC_BYTES", 8 * 1024 * 1024)
        # Validade do artefato de um job assíncrono.
        self.job_ttl_seconds = _env_int("ORI_EXPORT_JOB_TTL", 3600)
        # Máximo de barras em gráfico PNG/SVG.
        self.max_chart_points = _env_int("ORI_EXPORT_CHART_POINTS", 40)
        # Máximo de linhas renderizadas em imagem de tabela.
        self.max_png_rows = _env_int("ORI_EXPORT_PNG_ROWS", 120)
        # Nível de mascaramento: "standard" (padrão) ou "strict".
        self.masking_level = os.environ.get("ORI_EXPORT_MASKING", "standard")
        # Papel mínimo para solicitar exportação sem mascaramento.
        self.unmasked_min_role = os.environ.get("ORI_EXPORT_UNMASK_ROLE", "lead")
        # Assinatura de proveniência habilitada.
        self.provenance_signature = True
        self.role_levels = dict(ROLE_LEVELS)
        self.context_min_role = dict(CONTEXT_MIN_ROLE)
        for key, value in overrides.items():
            setattr(self, key, value)

    def level(self, role: str) -> int:
        return int(self.role_levels.get(role, 0))