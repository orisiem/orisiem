# ori_vulnscan/report.py
"""Relatorios: JSON, CSV e Markdown com resumo executivo e top riscos."""
from __future__ import annotations

import csv
import io
import json
import os

from .models import SEVERITY_RANK, Severity


def _counts(findings: list) -> dict:
    counts = {s.value: 0 for s in Severity}
    for finding in findings:
        counts[finding["severity"]] = counts.get(finding["severity"], 0) + 1
    return counts


def to_json(findings: list, tenant: str = "", overdue: list | None = None) -> str:
    payload = {
        "tenant": tenant,
        "total": len(findings),
        "por_severidade": _counts(findings),
        "sla_vencido": [f["id"] for f in (overdue or [])],
        "achados": findings,
    }
    return json.dumps(payload, ensure_ascii=False, indent=2, sort_keys=True)


def to_csv(findings: list) -> str:
    buffer = io.StringIO()
    fields = ["id", "priority_tier", "priority_score", "severity", "status",
              "host", "port", "service", "title", "cves", "cvss", "epss", "kev",
              "ssvc", "sla_due", "first_seen", "last_seen", "remediation"]
    writer = csv.DictWriter(buffer, fieldnames=fields, extrasaction="ignore")
    writer.writeheader()
    for finding in findings:
        row = dict(finding)
        row["cves"] = "|".join(finding.get("cves", []))
        writer.writerow(row)
    return buffer.getvalue()


def to_markdown(findings: list, tenant: str = "", overdue: list | None = None) -> str:
    counts = _counts(findings)
    lines = [f"# Relatorio de vulnerabilidades — {tenant or 'tenant'}", ""]
    lines += ["## Resumo executivo", "",
              f"- Total de achados: **{len(findings)}**",
              f"- Criticos: {counts['critical']} | Altos: {counts['high']} | "
              f"Medios: {counts['medium']} | Baixos: {counts['low']} | Info: {counts['info']}",
              f"- SLA vencido: **{len(overdue or [])}**", ""]
    lines += ["## Top 10 riscos (score ORI)", "",
              "| Tier | Score | Sev | Ativo | Porta | Achado | CVE | KEV | EPSS |",
              "|---|---|---|---|---|---|---|---|---|"]
    top = sorted(findings, key=lambda f: -float(f.get("priority_score", 0)))[:10]
    for f in top:
        lines.append("| {tier} | {score} | {sev} | {host} | {port} | {title} | {cves} | {kev} | {epss} |".format(
            tier=f.get("priority_tier", ""), score=f.get("priority_score", 0),
            sev=f.get("severity", ""), host=f.get("host", ""), port=f.get("port", ""),
            title=str(f.get("title", ""))[:80].replace("|", "/"),
            cves=",".join(f.get("cves", [])),
            kev="sim" if f.get("kev") else "nao",
            epss=f"{float(f.get('epss') or 0):.2f}"))
    if overdue:
        lines += ["", "## SLA vencido", ""]
        for f in overdue:
            lines.append(f"- {f['id']} ({f['severity']}, {f['priority_tier']}) — "
                         f"{f['host']}:{f['port']} — venceu em {f['sla_due']} — {f['title']}")
    return "\n".join(lines) + "\n"


def write_report(path: str, findings: list, fmt: str = "md", tenant: str = "",
                 overdue: list | None = None) -> str:
    fmt = fmt.lower()
    if fmt == "json":
        content = to_json(findings, tenant, overdue)
    elif fmt == "csv":
        content = to_csv(findings)
    elif fmt in ("md", "markdown"):
        content = to_markdown(findings, tenant, overdue)
    else:
        raise ValueError(f"formato nao suportado: {fmt}")
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(content)
    return path