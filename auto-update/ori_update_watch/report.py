"""Relatorio final de instalacao (JSON e Markdown) com o check dos 23 componentes."""

from __future__ import annotations

import json
from dataclasses import asdict, dataclass
from pathlib import Path

VERDICT_SUCCESS = "sucesso total"
VERDICT_WARNING = "sucesso com avisos"
VERDICT_ROLLBACK = "rollback executado"


@dataclass
class ModuleCheck:
    component: str
    version_before: str = ""
    version_after: str = ""
    status: str = "ok"
    smoke_test: str = ""
    smoke_result: str = ""
    duration_ms: int = 0
    critical: bool = False
    detail: str = ""

    def to_dict(self) -> dict:
        return asdict(self)


def compute_verdict(checks, rolled_back: bool = False) -> str:
    if rolled_back:
        return VERDICT_ROLLBACK
    if any(getattr(c, "status", "") == "falha" for c in checks):
        return VERDICT_WARNING
    if any(getattr(c, "status", "") == "aviso" for c in checks):
        return VERDICT_WARNING
    return VERDICT_SUCCESS


def build_report(
    *,
    tenant_id: str,
    operation: str,
    from_version: str,
    to_version: str,
    started_at: str,
    finished_at: str,
    checks,
    duration_seconds: float = 0.0,
    verdict: str | None = None,
    health: dict | None = None,
    fixed_items: list | None = None,
    reverted_items: list | None = None,
    applied_items: list | None = None,
    rollback: dict | None = None,
    backup_id: str = "",
    production_version: str = "",
    rollback_target: str = "",
    snapshot_id: str = "",
) -> dict:
    check_dicts = [c.to_dict() if hasattr(c, "to_dict") else dict(c) for c in checks]
    rollback = rollback or {"executed": False, "reason": "", "result": ""}
    summary = {"ok": 0, "aviso": 0, "falha": 0}
    for check in check_dicts:
        status = str(check.get("status", "ok"))
        summary[status] = summary.get(status, 0) + 1

    return {
        "schema": "ori.install.report/v1",
        "tenant_id": tenant_id,
        "operation": operation,
        "from_version": from_version,
        "to_version": to_version,
        "started_at": started_at,
        "finished_at": finished_at,
        "duration_seconds": round(float(duration_seconds), 3),
        "backup_id": backup_id,
        "snapshot_id": snapshot_id,
        "production_version": production_version,
        "rollback_target": rollback_target,
        "verdict": verdict or compute_verdict(checks, bool(rollback.get("executed"))),
        "checks_total": len(check_dicts),
        "checks_summary": summary,
        "checks": check_dicts,
        "health": health or {},
        "fixed_items": fixed_items or [],
        "reverted_items": reverted_items or [],
        "applied_items": applied_items or [],
        "rollback": rollback,
    }


def render_markdown(report: dict) -> str:
    lines = [
        "# Relatorio de instalacao - ORI SIEM",
        "",
        f"- Operacao: {report.get('operation')}",
        f"- Versao de origem: {report.get('from_version')}",
        f"- Versao de destino: {report.get('to_version')}",
        f"- Inicio: {report.get('started_at')}",
        f"- Fim: {report.get('finished_at')}",
        f"- Duracao: {report.get('duration_seconds', 0)} s",
        f"- Tenant: {report.get('tenant_id')}",
        f"- Snapshot: {report.get('snapshot_id') or '-'}",
        f"- Versao em producao apos a operacao: {report.get('production_version') or '-'}",
        f"- Veredito: **{report.get('verdict')}**",
        "",
        f"## Checks dos componentes ({report.get('checks_total', 0)})",
        "",
        "| Componente | Antes | Depois | Status | Teste de fumaca | Resultado | Tempo (ms) |",
        "| --- | --- | --- | --- | --- | --- | --- |",
    ]
    for check in report.get("checks", []):
        lines.append(
            "| {c} | {b} | {a} | {s} | {t} | {r} | {d} |".format(
                c=check.get("component", ""),
                b=check.get("version_before", "") or "-",
                a=check.get("version_after", "") or "-",
                s=check.get("status", ""),
                t=check.get("smoke_test", "") or "-",
                r=check.get("smoke_result", "") or "-",
                d=check.get("duration_ms", 0),
            )
        )

    summary = report.get("checks_summary", {})
    lines += [
        "",
        f"Resumo dos checks: ok={summary.get('ok', 0)}, "
        f"aviso={summary.get('aviso', 0)}, falha={summary.get('falha', 0)}",
    ]

    failed = [c for c in report.get("checks", []) if c.get("status") == "falha"]
    if failed:
        lines += ["", "## Falhas de check"]
        for check in failed:
            lines.append(
                f"- {check.get('component')}: {check.get('detail') or 'divergencia de versao'}"
            )

    health = report.get("health") or {}
    if health:
        lines += [
            "",
            "## Saude geral pos-instalacao",
            f"- CPU: {health.get('cpu_percent')}%",
            f"- Memoria: {health.get('mem_percent')}%",
            f"- Disco: {health.get('disk_percent')}%",
            f"- Fila de ingestao: {health.get('ingest_queue')}",
            f"- Latencia do pipeline: {health.get('pipeline_latency_ms')} ms",
            f"- EPS: {health.get('eps')}",
            f"- Eventos em quarentena: {health.get('quarantine_events')}",
            f"- Servicos inativos: {', '.join(health.get('services_inactive') or []) or 'nenhum'}",
        ]

    fixed = report.get("fixed_items") or []
    lines += ["", f"## Itens corrigidos ({len(fixed)})"]
    for item in fixed:
        lines.append(
            f"- [{item.get('kind')}/{item.get('severity')}] "
            f"{item.get('component')}: {item.get('description')}"
        )
    if not fixed:
        lines.append("- nenhum")

    reverted = report.get("reverted_items") or []
    if reverted:
        lines += ["", f"## Itens revertidos ({len(reverted)})"]
        for item in reverted:
            lines.append(f"- {item.get('component')}: {item.get('description')}")

    rollback = report.get("rollback") or {}
    lines += [
        "",
        "## Rollback",
        f"- Executado: {'sim' if rollback.get('executed') else 'nao'}",
        f"- Motivo: {rollback.get('reason') or '-'}",
        f"- Resultado: {rollback.get('result') or '-'}",
        f"- Versao alvo do rollback (producao): {rollback.get('target_version') or '-'}",
        f"- Snapshot utilizado: {rollback.get('snapshot_id') or rollback.get('backup_id') or '-'}",
        "",
    ]
    return "\n".join(lines)


def write_report(
    json_path: str | Path, md_path: str | Path, report: dict
) -> tuple[Path, Path]:
    jp = Path(json_path)
    mp = Path(md_path)
    jp.parent.mkdir(parents=True, exist_ok=True)
    mp.parent.mkdir(parents=True, exist_ok=True)

    tmp = jp.with_suffix(jp.suffix + ".tmp")
    tmp.write_text(
        json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
    )
    tmp.replace(jp)
    mp.write_text(render_markdown(report), encoding="utf-8")
    return jp, mp