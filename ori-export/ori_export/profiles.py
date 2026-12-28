"""Perfis de exportação por contexto do console do ORI SIEM.

v1.0.1 — ampliação de formatos nos contextos tabulares:
  * search  : + svg, png (imagem da tabela de resultados)
  * alerts  : + txt, svg, png
  * cases   : + txt, svg, png
  * assets  : + txt, svg, png
  * report  : + svg
  * audit   : inalterado (sem imagens por política; png continua negado)
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Dict, Optional, Tuple

from .models import Column


def C(name: str, label: str = "", kind: str = "text", sensitive: bool = False) -> Column:
    return Column(name=name, label=label, kind=kind, sensitive=sensitive)


@dataclass(frozen=True)
class Profile:
    key: str
    label: str
    description: str
    default_format: str
    formats: Tuple[str, ...]
    columns: Tuple[Column, ...]
    chart: Optional[dict] = None
    sync_rows: Optional[int] = None


PROFILES: Dict[str, Profile] = {
    "search": Profile(
        key="search",
        label="Busca / Discover",
        description="Resultados da busca, exatamente com o filtro e as colunas visíveis.",
        default_format="csv",
        formats=("csv", "json", "jsonl", "xlsx", "html", "txt", "svg", "png"),
        columns=(
            C("timestamp", "Timestamp", "datetime"),
            C("host", "Host"),
            C("source", "Fonte"),
            C("sourcetype", "Tipo de fonte"),
            C("severity", "Severidade"),
            C("rule", "Regra"),
            C("mitre", "Técnica MITRE"),
            C("src_ip", "IP de origem", sensitive=True),
            C("user", "Usuário", sensitive=True),
            C("message", "Mensagem"),
        ),
        sync_rows=5000,
    ),
    "dashboard": Profile(
        key="dashboard",
        label="Dashboard",
        description="Painel completo com os widgets e o período aplicado.",
        default_format="xlsx",
        formats=("xlsx", "csv", "json", "html", "png", "svg"),
        columns=(
            C("panel", "Painel"),
            C("metric", "Métrica"),
            C("value", "Valor", "number"),
            C("unit", "Unidade"),
            C("period", "Período"),
        ),
        chart={"type": "bar", "label": "panel", "value": "value"},
        sync_rows=5000,
    ),
    "widget": Profile(
        key="widget",
        label="Widget",
        description="Um único widget: série, tabela ou imagem fiel ao que está na tela.",
        default_format="png",
        formats=("png", "svg", "csv", "json", "xlsx"),
        columns=(
            C("label", "Categoria"),
            C("value", "Valor", "number"),
            C("share", "Participação (%)", "number"),
        ),
        chart={"type": "bar", "label": "label", "value": "value"},
        sync_rows=2000,
    ),
    "alerts": Profile(
        key="alerts",
        label="Fila de alertas",
        description="Fila filtrada de alertas com status, responsável e técnica MITRE.",
        default_format="csv",
        formats=("csv", "json", "jsonl", "xlsx", "html", "txt", "svg", "png"),
        columns=(
            C("alert_id", "ID do alerta"),
            C("created_at", "Criado em", "datetime"),
            C("severity", "Severidade"),
            C("rule", "Regra"),
            C("host", "Host"),
            C("src_ip", "IP de origem", sensitive=True),
            C("user", "Usuário", sensitive=True),
            C("status", "Status"),
            C("assignee", "Responsável"),
            C("mitre", "Técnica MITRE"),
        ),
        sync_rows=10000,
    ),
    "cases": Profile(
        key="cases",
        label="Casos e investigações",
        description="Caso com linha do tempo consolidada e indicadores de SLA.",
        default_format="html",
        formats=("html", "csv", "json", "xlsx", "txt", "svg", "png"),
        columns=(
            C("case_id", "ID do caso"),
            C("opened_at", "Aberto em", "datetime"),
            C("title", "Título"),
            C("severity", "Severidade"),
            C("status", "Status"),
            C("owner", "Responsável"),
            C("events", "Eventos", "number"),
            C("sla_hours", "SLA (h)", "number"),
            C("last_event", "Último evento", "datetime"),
        ),
        sync_rows=5000,
    ),
    "audit": Profile(
        key="audit",
        label="Trilha de auditoria",
        description="Eventos de auditoria do tenant; exportação auditada por si só.",
        default_format="jsonl",
        formats=("jsonl", "json", "csv", "xlsx", "html"),
        columns=(
            C("audit_id", "ID de auditoria"),
            C("timestamp", "Timestamp", "datetime"),
            C("actor", "Ator"),
            C("action", "Ação"),
            C("object", "Objeto"),
            C("outcome", "Resultado"),
            C("src_ip", "IP de origem", sensitive=True),
            C("hash", "Hash"),
        ),
        sync_rows=20000,
    ),
    "assets": Profile(
        key="assets",
        label="Inventário de ativos",
        description="Inventário de ativos com colunas estáveis para comparação.",
        default_format="csv",
        formats=("csv", "json", "xlsx", "html", "txt", "svg", "png"),
        columns=(
            C("asset_id", "ID do ativo"),
            C("hostname", "Hostname"),
            C("ip", "IP", sensitive=True),
            C("os", "Sistema operacional"),
            C("owner", "Proprietário"),
            C("criticality", "Criticidade"),
            C("last_seen", "Visto em", "datetime"),
            C("tags", "Tags"),
        ),
        sync_rows=20000,
    ),
    "report": Profile(
        key="report",
        label="Relatório",
        description="Relatório pronto para impressão/PDF com seções e métricas.",
        default_format="html",
        formats=("html", "xlsx", "json", "csv", "png", "svg"),
        columns=(
            C("section", "Seção"),
            C("metric", "Métrica"),
            C("value", "Valor", "number"),
            C("detail", "Detalhe"),
        ),
        chart={"type": "bar", "label": "metric", "value": "value"},
        sync_rows=5000,
    ),
}


def get_profile(context: str) -> Profile:
    key = (context or "").strip().lower()
    if key not in PROFILES:
        from .models import ExportDenied
        raise ExportDenied(
            "unknown_context",
            f"Contexto de exportação desconhecido: '{context}'.",
            {"available": sorted(PROFILES)},
        )
    return PROFILES[key]