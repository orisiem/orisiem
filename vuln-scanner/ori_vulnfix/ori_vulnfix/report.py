"""Relatorios do ciclo de remediacao: JSON, CSV e Markdown.

Conteudo: plano, aprovacao, execucao por host, rollback, re-teste,
mitigacoes e SLA por severidade. Segredos sao removidos antes da saida.
"""
from __future__ import annotations

import csv
import io
import json
import os

from .governance import GovernanceService
from .models import iso, utcnow

SENSITIVE_WORDS = ("secret", "senha", "password", "token", "credential",
                   "credencial", "api_key", "chave_privada")

CSV_FIELDS = ["plan_id", "plan_status", "host", "group", "order", "action",
              "kind", "package", "from_version", "to_version", "status",
              "exit_code", "requires_reboot", "output"]


def sanitize(value):
    """Remove segredos de qualquer estrutura antes de relatar."""
    if isinstance(value, dict):
        out = {}
        for key, item in value.items():
            if any(word in str(key).lower() for word in SENSITIVE_WORDS):
                out[key] = "***"
            else:
                out[key] = sanitize(item)
        return out
    if isinstance(value, list):
        return [sanitize(item) for item in value]
    return value


def _cell(text, limit=90) -> str:
    text = str(text if text is not None else "")
    text = text.replace("|", "/").replace("\n", " ").replace("\r", " ").strip()
    return text[:limit] + ("..." if len(text) > limit else "")


def collect_cycle(store, tenant_id, plan_id=None, findings=None,
                  now=None) -> dict:
    """Monta o ciclo completo do tenant (opcionalmente de um plano so)."""
    now = now or utcnow()
    plans = store.list(tenant_id, "plan")
    executions = store.list(tenant_id, "execution")
    verifications = store.list(tenant_id, "verification")
    mitigations = store.list(tenant_id, "mitigation")
    if plan_id:
        plans = [p for p in plans if p.get("id") == plan_id]
        executions = [e for e in executions if e.get("plan_id") == plan_id]
        verifications = [v for v in verifications if v.get("plan_id") == plan_id]

    cycle = []
    for plan in plans:
        pid = plan.get("id")
        approvals = plan.get("approvals") or []
        last_approval = approvals[-1] if approvals else None
        plan_exec = [e for e in executions if e.get("plan_id") == pid]
        last_exec = (sorted(plan_exec, key=lambda e: e.get("started_at", ""))[-1]
                     if plan_exec else None)
        plan_ver = [v for v in verifications if v.get("plan_id") == pid]
        last_ver = (sorted(plan_ver, key=lambda v: v.get("at", ""))[-1]
                    if plan_ver else None)
        steps = []
        for step in plan.get("steps") or []:
            steps.append({
                "order": step.get("order"), "host": step.get("host"),
                "group": step.get("group"), "action": step.get("action"),
                "kind": step.get("kind"), "package": step.get("package", ""),
                "from_version": step.get("from_version", ""),
                "to_version": step.get("to_version", ""),
                "status": step.get("status"), "exit_code": step.get("exit_code"),
                "requires_reboot": bool(step.get("requires_reboot")),
                "output": str(step.get("output") or "")[:300],
            })
        risk = plan.get("risk") or {}
        cycle.append({
            "id": pid, "title": plan.get("title", ""),
            "status": plan.get("status"), "tenant_id": plan.get("tenant_id"),
            "created_by": plan.get("created_by"),
            "created_at": plan.get("created_at"), "digest": plan.get("digest"),
            "window": plan.get("window"), "executed_at": plan.get("executed_at"),
            "verified_at": plan.get("verified_at"),
            "approval": ({"actor": last_approval.get("actor"),
                          "decision": last_approval.get("decision"),
                          "at": last_approval.get("at"),
                          "expires_at": last_approval.get("expires_at"),
                          "comment": last_approval.get("comment", "")}
                         if last_approval else None),
            "execution": ({"id": last_exec.get("id"),
                           "status": last_exec.get("status"),
                           "mode": last_exec.get("mode"),
                           "started_at": last_exec.get("started_at"),
                           "finished_at": last_exec.get("finished_at"),
                           "host_status": last_exec.get("host_status") or {},
                           "aborted_reason": last_exec.get("aborted_reason", "")}
                          if last_exec else None),
            "rollbacks": list((last_exec or {}).get("rollbacks") or []) +
                         list(plan.get("rollbacks") or []),
            "verification": ({"id": last_ver.get("id"),
                              "scan_id": last_ver.get("scan_id"),
                              "status": last_ver.get("status"),
                              "at": last_ver.get("at"),
                              "confirmed": last_ver.get("confirmed"),
                              "resolved": last_ver.get("resolved") or [],
                              "reopened": last_ver.get("reopened") or []}
                             if last_ver else None),
            "risk": {"bloqueios": risk.get("bloqueios", []),
                     "avisos": risk.get("avisos", []),
                     "mitigacoes": risk.get("mitigacoes", []),
                     "grupos": risk.get("grupos", {})},
            "steps": steps,
        })

    sla = GovernanceService(store).sla_summary(findings, now=now)
    payload = {
        "tenant": tenant_id,
        "gerado_em": iso(now),
        "planos": cycle,
        "mitigacoes": mitigations,
        "sla": sla,
        "resumo": {
            "planos": len(cycle),
            "executados": sum(1 for c in cycle if c["execution"]),
            "verificados": sum(1 for c in cycle
                               if c["verification"] and
                               c["verification"].get("confirmed")),
            "mitigacoes": len(mitigations),
        },
    }
    return sanitize(payload)


# ---------------------------------------------------------------- formatos
def to_json(cycle: dict) -> str:
    return json.dumps(cycle, ensure_ascii=False, indent=2, sort_keys=True)


def to_csv(cycle: dict) -> str:
    buffer = io.StringIO()
    writer = csv.DictWriter(buffer, fieldnames=CSV_FIELDS)
    writer.writeheader()
    for plan in cycle.get("planos", []):
        for step in plan.get("steps", []):
            writer.writerow({
                "plan_id": plan.get("id"), "plan_status": plan.get("status"),
                "host": step.get("host"), "group": step.get("group"),
                "order": step.get("order"), "action": step.get("action"),
                "kind": step.get("kind"), "package": step.get("package"),
                "from_version": step.get("from_version"),
                "to_version": step.get("to_version"),
                "status": step.get("status"), "exit_code": step.get("exit_code"),
                "requires_reboot": step.get("requires_reboot"),
                "output": _cell(step.get("output"), 300),
            })
    return buffer.getvalue()


def to_markdown(cycle: dict) -> str:
    resumo = cycle.get("resumo") or {}
    lines = [f"# Relatorio do ciclo de remediacao — {cycle.get('tenant', '')}",
             "", f"Gerado em: {cycle.get('gerado_em', '')}", "",
             "## Resumo", "",
             f"- Planos: {resumo.get('planos', 0)}",
             f"- Planos executados: {resumo.get('executados', 0)}",
             f"- Planos verificados (re-teste confirmado): {resumo.get('verificados', 0)}",
             f"- Mitigacoes: {resumo.get('mitigacoes', 0)}", "",
             "## Planos", "",
             "| Plano | Status | Criado por | Aprovado por | Execucao | Re-teste |",
             "|---|---|---|---|---|---|"]
    for plan in cycle.get("planos", []):
        approval = plan.get("approval") or {}
        execution = plan.get("execution") or {}
        verification = plan.get("verification") or {}
        lines.append("| {} | {} | {} | {} | {} | {} |".format(
            _cell(plan.get("id"), 24), _cell(plan.get("status"), 24),
            _cell(plan.get("created_by"), 20),
            _cell(approval.get("actor", "-"), 20),
            _cell(execution.get("status", "-"), 20),
            _cell(verification.get("status", "-"), 20)))

    lines += ["", "## Execucao por host", ""]
    any_exec = False
    for plan in cycle.get("planos", []):
        execution = plan.get("execution") or {}
        host_status = execution.get("host_status") or {}
        for host, status in sorted(host_status.items()):
            any_exec = True
            lines.append(f"- {_cell(host)} — {_cell(status)} "
                         f"(plano {_cell(plan.get('id'), 24)})")
    if not any_exec:
        lines.append("- sem execucoes registradas")

    lines += ["", "## Rollback", ""]
    any_rb = False
    for plan in cycle.get("planos", []):
        for record in plan.get("rollbacks", []):
            any_rb = True
            lines.append(f"- plano {_cell(plan.get('id'), 24)} host "
                         f"{_cell(record.get('host'))} — {_cell(record.get('status'))} "
                         f"— motivo: {_cell(record.get('motivo'), 60)}")
    if not any_rb:
        lines.append("- nenhum rollback registrado")

    lines += ["", "## Re-teste", "",
              "| Plano | Scan | Status | Resolvidos | Reabertos |",
              "|---|---|---|---|---|"]
    for plan in cycle.get("planos", []):
        verification = plan.get("verification") or {}
        if verification:
            lines.append("| {} | {} | {} | {} | {} |".format(
                _cell(plan.get("id"), 24), _cell(verification.get("scan_id"), 24),
                _cell(verification.get("status"), 20),
                len(verification.get("resolved") or []),
                len(verification.get("reopened") or [])))

    lines += ["", "## Mitigacoes", "",
              "| Mitigacao | Host | Tipo | Status | Prazo | Justificativa |",
              "|---|---|---|---|---|---|"]
    for doc in cycle.get("mitigacoes", []):
        lines.append("| {} | {} | {} | {} | {} | {} |".format(
            _cell(doc.get("id"), 24), _cell(doc.get("host"), 24),
            _cell(doc.get("tipo"), 24), _cell(doc.get("status"), 16),
            _cell(doc.get("expires_at"), 24),
            _cell(doc.get("justification"), 60)))

    sla = cycle.get("sla") or {}
    lines += ["", "## SLA por severidade", "",
              "| Severidade | Dias | Abertos | Vencidos | Proximos |",
              "|---|---|---|---|---|"]
    for sev, row in sorted((sla.get("por_severidade") or {}).items()):
        lines.append(f"| {sev} | {row.get('dias', '-')} | {row.get('abertos', 0)} "
                     f"| {row.get('vencidos', 0)} | {row.get('proximos', 0)} |")
    if not sla.get("disponivel"):
        lines.append("")
        lines.append("_Achados do scanner nao informados neste relatorio; "
                     "SLA calculado apenas com a tabela de dias._")
    return "\n".join(lines) + "\n"


def write_report(path: str, cycle: dict, fmt: str = "md") -> str:
    fmt = fmt.lower()
    if fmt == "json":
        content = to_json(cycle)
    elif fmt == "csv":
        content = to_csv(cycle)
    elif fmt in ("md", "markdown"):
        content = to_markdown(cycle)
    else:
        raise ValueError(f"formato nao suportado: {fmt}")
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(content)
    return path