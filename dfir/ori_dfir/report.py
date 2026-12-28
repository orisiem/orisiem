# ori_dfir/report.py
"""Relatorio tecnico do caso (HTML pronto para PDF) com aprovacao humana obrigatoria.

Regras de aprovacao (segregacao de funcoes):
  - aprovacao e ato exclusivo do papel 'reviewer' no caso;
  - quem gerou o rascunho nunca aprova;
  - emissao so ocorre depois de aprovado por humano.
"""
from __future__ import annotations

import hashlib
import html

from .errors import PermissionDenied, ValidationError
from .timeutil import utc_now

_CSS = """
body{font-family:Georgia,'Times New Roman',serif;max-width:920px;margin:2rem auto;padding:0 1rem;color:#111;line-height:1.5}
h1,h2,h3{font-family:Arial,Helvetica,sans-serif}
h1{font-size:1.5rem;border-bottom:2px solid #111;padding-bottom:.3rem}
h2{font-size:1.15rem;margin-top:2rem;border-bottom:1px solid #999}
table{border-collapse:collapse;width:100%;margin:.6rem 0;font-size:.82rem}
th,td{border:1px solid #999;padding:4px 6px;vertical-align:top;text-align:left;word-break:break-word}
th{background:#efefef}
code{font-family:Consolas,'Courier New',monospace;font-size:.82em;word-break:break-all}
.small{font-size:.8rem;color:#444}
.sev{font-weight:bold}
.box{border:1px solid #999;padding:.6rem;margin:.6rem 0;background:#fafafa}
@media print{body{margin:0;max-width:none}h2{page-break-after:avoid}table{page-break-inside:auto}}
"""


def _esc(value) -> str:
    return html.escape("" if value is None else str(value), quote=True)


def _table(headers, rows) -> str:
    head = "".join(f"<th>{_esc(h)}</th>" for h in headers)
    body = "".join(
        "<tr>" + "".join(f"<td>{_esc(c)}</td>" for c in row) + "</tr>" for row in rows
    )
    return f"<table><thead><tr>{head}</tr></thead><tbody>{body}</tbody></table>"


def _render_sections(store, case, summary, methodology, conclusions) -> str:
    cid = case["id"]
    out = []

    out.append("<h1>Relatorio Tecnico Pericial — ORI DFIR</h1>")
    out.append("<h2>1. Identificacao do caso</h2>")
    out.append(_table(["Campo", "Valor"], [
        ["Tenant", case["tenant_id"]],
        ["Codigo do caso", case["code"]],
        ["Titulo", case["title"]],
        ["Descricao", case["description"]],
        ["Status", case["status"]],
        ["Retencao legal (legal hold)", "ATIVO" if case["legal_hold"] else "nao ativo"],
        ["Motivo do legal hold", case.get("legal_hold_reason") or "-"],
        ["Criado em (UTC)", case["created_at_utc"]],
        ["Criado por", case["created_by"]],
    ]))

    out.append("<h2>2. Sumario executivo</h2>")
    out.append(f"<p>{_esc(summary) if summary else 'Nao informado pelo examinador.'}</p>")

    out.append("<h2>3. Metodologia</h2>")
    out.append(f"<p>{_esc(methodology) if methodology else 'Nao informado pelo examinador.'}</p>")
    plans = store.list_plans(cid)
    if plans:
        rows = []
        for p in plans:
            done = sum(1 for i in p["checklist"] if i.get("done"))
            rows.append([p["id"], p["source_type"], p["method"], f"{done}/{len(p['checklist'])}", p["status"]])
        out.append("<h3>3.1 Planos de aquisicao registrados</h3>")
        out.append(_table(["Plano", "Fonte", "Metodo", "Checklist", "Status"], rows))
    members = store.members(cid)
    if members:
        out.append("<h3>3.2 Equipe e papeis</h3>")
        out.append(_table(["Usuario", "Papel", "Vinculado em (UTC)", "Por"],
                          [[m["user_name"], m["role"], m["added_at_utc"], m["added_by"]] for m in members]))

    out.append("<h2>4. Evidencias e cadeia de custodia</h2>")
    evs = store.list_evidence(cid)
    if not evs:
        out.append("<p>Nenhuma evidencia registrada.</p>")
    for ev in evs:
        out.append(f"<h3>4.{evs.index(ev) + 1} {_esc(ev['id'])} — {_esc(ev['label'])}</h3>")
        out.append(_table(["Campo", "Valor"], [
            ["Tipo de fonte", ev["source_type"]],
            ["Origem", ev["origin"]],
            ["Coletor", ev["collector"]],
            ["Coleta (UTC)", ev["collected_at_utc"]],
            ["Tamanho (bytes)", ev["size_bytes"]],
            ["SHA-256 na coleta", ev["sha256"]],
            ["Copia de trabalho", "sim (de " + str(ev["parent_evidence_id"]) + ")" if ev["is_working_copy"] else "nao"],
            ["Observacoes", ev["notes"]],
        ]))
        trail = store.custody_trail(ev["id"])
        chain_ok, broken = store.verify_custody_chain(ev["id"])
        out.append(
            "<p class='small'>Cadeia de custodia: "
            + ("integra" if chain_ok else f"INVALIDA no seq {broken}")
            + " (encadeamento SHA-256 append-only).</p>"
        )
        out.append(_table(
            ["Seq", "Acao", "Responsavel", "Quando (UTC)", "Motivo", "Local", "Hash observado", "Hash da entrada"],
            [[c["seq"], c["action"], c["actor"], c["at_utc"], c["reason"], c["location"],
              c["hash_observed"], c["entry_hash"]] for c in trail],
        ))

    out.append("<h2>5. Super-timeline (UTC)</h2>")
    events = store.list_events(cid, limit=1000)
    if events:
        out.append("<p class='small'>Horarios normalizados para UTC; o timestamp original e o fuso aplicado "
                   "permanecem preservados nas colunas Origem e Fuso (min).</p>")
        out.append(_table(
            ["UTC", "Fuso (min)", "Origem", "Entidade", "Acao", "Descricao", "Evidencia", "Referencia"],
            [[e["timestamp_utc"], e["tz_offset_minutes"], e["timestamp_raw"], e["entity"], e["action"],
              e["description"], e["evidence_id"], e["raw_ref"]] for e in events],
        ))
    else:
        out.append("<p>Nenhum evento normalizado.</p>")

    out.append("<h2>6. Achados</h2>")
    findings = store.list_findings(cid)
    if not findings:
        out.append("<p>Nenhum achado registrado.</p>")
    for f in findings:
        out.append(f"<h3>6.{findings.index(f) + 1} {_esc(f['title'])}</h3>")
        out.append(f"<p><span class='sev'>Severidade:</span> {_esc(f['severity'])} | "
                   f"<span class='sev'>Status:</span> {_esc(f['status'])} | "
                   f"<span class='sev'>Autor:</span> {_esc(f['created_by'])} ({_esc(f['created_at_utc'])})</p>")
        out.append(f"<p>{_esc(f['description'])}</p>")
        out.append(_table(
            ["Evidencia", "Artefato", "Evento", "Timestamp (UTC)", "Nota"],
            [[c["evidence_id"], c["artifact_id"], c["event_id"], c["timestamp_utc"], c["note"]]
             for c in f["citations"]],
        ))

    out.append("<h2>7. Indicadores (IOCs)</h2>")
    iocs = store.list_iocs(cid)
    if iocs:
        out.append(_table(
            ["Tipo", "Valor", "Primeira observacao (UTC)", "Confianca", "Evidencia", "Evento", "Contexto"],
            [[i["ioc_type"], i["value"], i["first_seen_utc"], i["confidence"], i["evidence_id"],
              i["event_id"], i["context"]] for i in iocs],
        ))
    else:
        out.append("<p>Nenhum IOC extraido.</p>")

    out.append("<h2>8. Conclusoes</h2>")
    out.append(f"<p>{_esc(conclusions) if conclusions else 'Nao informadas pelo examinador.'}</p>")
    return "\n".join(out)


def _wrap_document(case, version, sections, content_hash) -> str:
    return (
        "<!DOCTYPE html>\n<html lang=\"pt-BR\"><head><meta charset=\"utf-8\">"
        f"<title>ORI DFIR — {_esc(case['code'])} v{version}</title>"
        f"<style>{_CSS}</style></head><body>\n"
        f"{sections}\n"
        f"<div class='box small'>Versao do relatorio: {version}. Hash SHA-256 do conteudo tecnico: "
        f"<code>{content_hash}</code>. Documento gerado pelo modulo ORI DFIR e pendente de aprovacao humana "
        "ate a emissao.</div>\n</body></html>\n"
    )


def create_report_draft(store, *, tenant_id, case_id, actor, summary, methodology,
                        conclusions, notes="") -> dict:
    store.authorize(case_id, actor, "report.draft")
    case = store.get_case(tenant_id, case_id)
    sections = _render_sections(store, case, summary, methodology, conclusions)
    content_hash = hashlib.sha256(sections.encode("utf-8")).hexdigest()
    version = store.next_report_version(case_id)
    html_doc = _wrap_document(case, version, sections, content_hash)
    report_id = store.insert_report(case_id, version, html_doc, content_hash, actor, notes)
    store.record_audit(tenant_id, case_id, actor, "report.draft", "report", report_id,
                       {"version": version, "content_sha256": content_hash})
    return {"report_id": report_id, "version": version, "status": "draft",
            "content_sha256": content_hash, "html": html_doc}


def approve_report(store, *, tenant_id, case_id, actor, report_id, notes="") -> dict:
    """Aprovacao humana: exclusiva do papel 'reviewer', nunca do autor do rascunho."""
    role = store.authorize(case_id, actor, "report.approve")
    if role != "reviewer":
        raise PermissionDenied(
            f"segregacao de funcoes: aprovacao do relatorio e exclusiva do papel 'reviewer' "
            f"(papel atual: '{role}')"
        )
    store.get_case(tenant_id, case_id)
    rep = store.get_report(case_id, report_id)
    if rep["status"] != "draft":
        raise ValidationError(f"relatorio nao esta em rascunho (status={rep['status']})")
    if rep["generated_by"] == actor:
        raise PermissionDenied(
            "segregacao de funcoes: quem gerou o rascunho nao pode aprova-lo"
        )
    at = utc_now()
    store.conn.execute(
        "UPDATE reports SET status='approved', approved_by=?, approved_at_utc=?, notes=? WHERE id=?",
        (actor, at, notes or rep["notes"] or "", report_id),
    )
    store.conn.commit()
    store.record_audit(tenant_id, case_id, actor, "report.approve", "report", report_id,
                       {"version": rep["version"], "content_sha256": rep["content_sha256"]})
    return store.get_report(case_id, report_id)


def issue_report(store, *, tenant_id, case_id, actor, report_id) -> dict:
    """Emissao: somente depois de aprovado por humano diferente do autor do rascunho."""
    role = store.authorize(case_id, actor, "report.issue")
    if role != "reviewer":
        raise PermissionDenied(
            f"segregacao de funcoes: a emissao do relatorio e exclusiva do papel 'reviewer' "
            f"(papel atual: '{role}')"
        )
    store.get_case(tenant_id, case_id)
    rep = store.get_report(case_id, report_id)
    if rep["status"] != "approved":
        raise ValidationError(
            f"relatorio precisa estar aprovado antes da emissao (status={rep['status']})"
        )
    if not rep["approved_by"]:
        raise ValidationError("relatorio sem aprovador humano registrado")
    at = utc_now()
    store.conn.execute(
        "UPDATE reports SET status='issued', issued_at_utc=? WHERE id=?", (at, report_id)
    )
    store.conn.commit()
    store.record_audit(tenant_id, case_id, actor, "report.issue", "report", report_id,
                       {"version": rep["version"]})
    return store.get_report(case_id, report_id)


def check_report_integrity(rep) -> bool:
    """Confere se o hash do conteudo ainda corresponde ao texto do corpo."""
    body_start = rep["html"].find("<h1>")
    body_end = rep["html"].find("<div class='box small'>", body_start)
    if body_start == -1 or body_end == -1:
        return False
    body = rep["html"][body_start:body_end].rstrip("\n")
    return hashlib.sha256(body.encode("utf-8")).hexdigest() == rep["content_sha256"]