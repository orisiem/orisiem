"""grc/reports.py — relatório de auditoria (JSON + HTML imprimível) e relatório executivo."""
import datetime
import hashlib
import html
import json

from . import audit, db, findings, policies, rbac


def report_hash(report):
    text = json.dumps(report, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def audit_report(conn, tenant_id, program_id, role="leitor"):
    rbac.require(role, "report.read")
    prog = audit.program_detail(conn, tenant_id, program_id, role="leitor")
    items = audit.checklist(conn, tenant_id, program_id, role="leitor")
    findings_rows = findings.list_findings(conn, tenant_id, program_id=program_id, role="leitor")
    enriched = []
    for f in findings_rows:
        plans = [dict(p) for p in conn.execute(
            "SELECT * FROM action_plans WHERE finding_id=? ORDER BY due_date", (f["id"],)).fetchall()]
        for p in plans:
            p["follow_ups"] = [dict(u) for u in conn.execute(
                "SELECT * FROM follow_ups WHERE action_plan_id=? ORDER BY follow_date",
                (p["id"],)).fetchall()]
        enriched.append({"finding": f, "action_plans": plans})
    report = {
        "tipo": "relatorio_auditoria",
        "gerado_em": db.utc_now(),
        "programa": prog,
        "checklist": {
            "total": len(items),
            "por_conclusao": prog["checklist_resumo"],
            "itens": [{"item_no": i["item_no"], "catalogo": i["catalog_code"], "tema": i["theme"],
                       "pergunta": i["question"], "conclusao": i["conclusion"],
                       "testado_por": i["tested_by"], "evidencia": i["evidence_ref"]}
                      for i in items],
        },
        "achados": enriched,
        "trilha": [dict(r) for r in conn.execute(
            "SELECT seq, actor, actor_role, action, entity, entity_id, entry_hash, created_at"
            " FROM audit_log WHERE tenant_id=? ORDER BY seq", (tenant_id,)).fetchall()],
    }
    report["hash_relatorio"] = report_hash(report)
    return report


_CSS = """
body{font-family:Segoe UI,Arial,sans-serif;font-size:13px;color:#1b1f24;margin:24px;}
h1{font-size:20px;border-bottom:2px solid #2f5d8a;padding-bottom:6px;}
h2{font-size:15px;margin-top:22px;color:#2f5d8a;}
table{border-collapse:collapse;width:100%;margin-top:8px;}
th,td{border:1px solid #c8d2dc;padding:5px 7px;text-align:left;vertical-align:top;}
th{background:#eef3f8;}
.small{font-size:11px;color:#5b6670;}
.tag{padding:1px 6px;border-radius:8px;background:#eef3f8;font-size:11px;}
"""


def _table(headers, rows):
    head = "".join("<th>{}</th>".format(html.escape(h)) for h in headers)
    body = "".join(
        "<tr>{}</tr>".format("".join("<td>{}</td>".format(html.escape(str(c))) for c in row))
        for row in rows)
    return "<table><thead><tr>{}</tr></thead><tbody>{}</tbody></table>".format(head, body)


def audit_report_html(conn, tenant_id, program_id, role="leitor"):
    """HTML imprimível e autocontido (sem recursos externos)."""
    rep = audit_report(conn, tenant_id, program_id, role=role)
    p = rep["programa"]
    parts = ["<!DOCTYPE html><html lang='pt-BR'><head><meta charset='utf-8'>",
             "<title>Relatório de Auditoria — {}</title>".format(html.escape(p["name"])),
             "<style>{}</style></head><body>".format(_CSS),
             "<h1>Relatório de Auditoria — ORI SIEM</h1>",
             "<p class='small'>Programa: {} | Período: {} a {} | Líder: {} | Status: {}</p>".format(
                 html.escape(p["name"]), html.escape(p["period_start"]),
                 html.escape(p["period_end"]), html.escape(p["lead"]), html.escape(p["status"])),
             "<h2>Escopo e critérios</h2>",
             "<p>{}<br><span class='small'>Critérios: {}</span></p>".format(
                 html.escape(p["scope"]), html.escape(p.get("criteria") or "")),
             "<h2>Checklist</h2>",
             _table(["Item", "Catálogo", "Tema", "Pergunta", "Conclusão", "Testado por", "Evidência"],
                    [[i["item_no"], i["catalogo"], i["tema"], i["pergunta"], i["conclusao"],
                      i["testado_por"] or "", i["evidencia"] or ""] for i in rep["checklist"]["itens"]]),
             "<h2>Achados e planos de ação</h2>"]
    for bloco in rep["achados"]:
        f = bloco["finding"]
        parts.append("<h3>{} — {} ({})</h3>".format(
            html.escape(f["code"]), html.escape(f["title"]), html.escape(f["severity"])))
        parts.append("<p class='small'>Categoria: {} | Origem: {} | Status: {} | Criador: {}".format(
            html.escape(f["category"]), html.escape(f["source"]), html.escape(f["status"]),
            html.escape(f["created_by"])))
        parts.append("<p>{}".format(html.escape(f["condition"])))
        parts.append("<p class='small'>Causa raiz: {} | Recomendação: {}".format(
            html.escape(f.get("root_cause") or ""), html.escape(f.get("recommendation") or "")))
        if bloco["action_plans"]:
            parts.append(_table(
                ["Ação", "Responsável", "Prazo", "Status", "Progresso", "Follow-ups"],
                [[a["action"], a["responsible"], a["due_date"], a["status"],
                  "{}%".format(a["progress"]), len(a["follow_ups"])] for a in bloco["action_plans"]]))
    parts.append("<h2>Trilha</h2>")
    parts.append(_table(["Seq", "Ator", "Papel", "Ação", "Entidade", "Hash"],
                        [[t["seq"], t["actor"], t["actor_role"], t["action"],
                          "{}:{}".format(t["entity"], t["entity_id"]), t["entry_hash"][:16]]
                         for t in rep["trilha"]]))
    parts.append("<p class='small'>Hash do relatório: {}</p>".format(html.escape(rep["hash_relatorio"])))
    parts.append("</body></html>")
    return "\n".join(parts)


def executive_report_html(conn, tenant_id, role="leitor", period=None):
    """Relatório executivo de conformidade, autocontido e imprimível."""
    d = policies.compliance_dashboard(conn, tenant_id, role=role, period=period)
    r = d["resumo"]
    parts = ["<!DOCTYPE html><html lang='pt-BR'><head><meta charset='utf-8'>",
             "<title>Conformidade Executiva — ORI SIEM</title>",
             "<style>{}</style></head><body>".format(_CSS),
             "<h1>Relatório Executivo de Conformidade — ORI SIEM</h1>",
             "<p class='small'>Tenant: {} | Período: {} | Gerado em {}</p>".format(
                 html.escape(d["tenant_id"]), html.escape(d["periodo"]), html.escape(d["gerado_em"])),
             "<h2>Indicadores</h2>",
             _table(["Indicador", "Valor"], [[c.replace("_", " "), v] for c, v in r.items()]),
             "<h2>Conformidade por framework</h2>",
             _table(["Código", "Framework", "Cobertura %", "Total", "Lacunas"],
                    [[c["code"], c["name"], c["coverage_pct"], c["total"], c["gaps"]]
                     for c in d["conformidade_por_framework"]]),
             "<h2>Achados por severidade</h2>",
             _table(["Severidade", "Quantidade"],
                    [[k, v] for k, v in d["achados"]["por_severidade"].items()] or [["—", "0"]]),
             "<h2>Riscos por banda</h2>",
             _table(["Banda", "Quantidade"],
                    [[k, v] for k, v in d["riscos"]["por_banda"].items()] or [["—", "0"]]),
             "<h2>KRIs</h2>",
             _table(["Status", "Quantidade"],
                    [[k, v] for k, v in d["kris"]["por_status"].items()] or [["sem_dados", "0"]]),
             "<p class='small'>Relatório gerado pelo módulo GRC do ORI SIEM. Dados sintéticos.</p>",
             "</body></html>"]
    return "\n".join(parts)