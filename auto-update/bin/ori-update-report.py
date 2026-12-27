#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""ORI SIEM · Relatório diário da rotina de atualização.

Consolida a trilha de auditoria, os relatórios dos módulos e a fila de
aprovações nas últimas 24 horas e entrega: o que atualizou, o que falhou e
o que aguarda aprovação. Gera JSON + Markdown, grava no outbox e envia ao
webhook configurado. Dry-run por padrão (não envia nada sem --apply).
"""
from __future__ import annotations

import argparse
import datetime as dt
import json
import re
import sys
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "lib"))
import ori_common as oc  # noqa: E402

COMPONENT = "report"
OK_STATUS = {"ok", "atualizado", "sem_atualizacoes", "noop", "simulacao", "dry_run"}
FAIL_STATUS = {"erro", "parcial", "rollback", "canario_falhou", "rollback_erro", "error"}
MODULES = ("system", "siem", "agents", "intel", "apts")


def collect_audit(hours=26):
    today = dt.datetime.now(dt.timezone.utc).date()
    days = {(today - dt.timedelta(days=1)).isoformat(), today.isoformat()}
    cutoff = oc.iso(dt.datetime.now(dt.timezone.utc) - dt.timedelta(hours=hours))
    rows = []
    for d in sorted(days):
        for rec in oc.read_audit(d):
            if (rec.get("ts") or "") >= cutoff:
                rows.append(rec)
    return rows


def latest_reports(hours=26):
    d = oc.STATE_DIR / "reports"
    cutoff = oc.iso(dt.datetime.now(dt.timezone.utc) - dt.timedelta(hours=hours))
    out = {}
    if not d.exists():
        return out
    for p in sorted(d.glob("*.json")):
        if p.name.startswith("daily-"):
            continue
        data = oc.read_json(p, {}) or {}
        ts = data.get("ts") or ""
        if ts < cutoff:
            continue
        comp = data.get("component") or re.sub(r"-\d{8}T.*$", "", p.stem)
        if comp not in out or (out[comp].get("ts") or "") <= ts:
            out[comp] = {"file": p.name, "ts": ts, "status": data.get("status"),
                         "detail": data.get("detail"), "real": data.get("real"),
                         "payload_keys": sorted(data.keys())}
    return out


def summarize(rows, reports):
    resumo = {}
    for m in MODULES:
        mod_rows = [r for r in rows if r.get("component") == m]
        rep = reports.get(m) or {}
        updated, failed, pending = [], [], []
        for r in mod_rows:
            st = r.get("status")
            if st in ("ok", "atualizado") and r.get("action") in ("apply", "update",
                                                                  "agent_update", "rules_update"):
                updated.append({"acao": r.get("action"), "payload":
                                {k: v for k, v in r.items()
                                 if k in ("alterados", "from_", "to", "versao", "alvo",
                                          "pacotes", "backup_id", "agent")}})
            elif st in ("error", "rolled_back") or r.get("action", "").endswith("_error"):
                failed.append({"acao": r.get("action"), "status": st,
                               "detalhe": r.get("detail") or r.get("stderr")})
            elif st in ("pending", "awaiting_approval"):
                pending.append({"acao": r.get("action"), "approval_id": r.get("approval_id"),
                                "detalhe": r.get("reason") or r.get("detail")})
        resumo[m] = {
            "status": rep.get("status") or ("sem_execucao" if not mod_rows else "ver_auditoria"),
            "detalhe": rep.get("detail"),
            "execucoes": len(mod_rows),
            "atualizacoes": updated[:30],
            "falhas": failed[:30],
            "aguardando_aprovacao": pending[:30],
        }
    return resumo


def build_markdown(cfg, resumo, pendentes, janela, gerado_em):
    L = [f"# ORI SIEM · Relatório diário da rotina de atualização",
         "",
         f"- **Site:** {cfg.get('site')}",
         f"- **Janela analisada:** {janela[0]} → {janela[1]}",
         f"- **Gerado em:** {gerado_em}",
         f"- **Modo de operação:** {cfg.get('mode')}",
         "", "## Resumo por módulo", "",
         "| Módulo | Status | Execuções | Atualizações | Falhas | Aguardando aprovação |",
         "|---|---|---|---|---|---|"]
    for m in MODULES:
        r = resumo.get(m, {})
        L.append(f"| {m} | {r.get('status')} | {r.get('execucoes', 0)} | "
                 f"{len(r.get('atualizacoes', []))} | {len(r.get('falhas', []))} | "
                 f"{len(r.get('aguardando_aprovacao', []))} |")
    L += ["", "## O que atualizou", ""]
    any_upd = False
    for m in MODULES:
        for u in resumo.get(m, {}).get("atualizacoes", []):
            any_upd = True
            L.append(f"- **{m}** · {u.get('acao')} · `{json.dumps(u.get('payload'), ensure_ascii=False)}`")
    if not any_upd:
        L.append("- Nenhuma atualização aplicada na janela.")
    L += ["", "## O que falhou", ""]
    any_fail = False
    for m in MODULES:
        for f in resumo.get(m, {}).get("falhas", []):
            any_fail = True
            L.append(f"- **{m}** · {f.get('acao')} · {f.get('status')} · {f.get('detalhe')}")
    if not any_fail:
        L.append("- Nenhuma falha registrada na janela.")
    L += ["", "## Aguardando aprovação", ""]
    if pendentes:
        L.append("| ID | Componente | Ação | Motivo | Expira em |")
        L.append("|---|---|---|---|---|")
        for p in pendentes:
            L.append(f"| {p.get('id')} | {p.get('component')} | {p.get('action')} | "
                     f"{p.get('reason')} | {p.get('expires_at')} |")
    else:
        L.append("- Nenhuma aprovação pendente.")
    L += ["", "## Comandos de operação", "",
          "```bash",
          "sudo /opt/ori-update/bin/ori-update-approvals.py list",
          "sudo /opt/ori-update/bin/ori-update-approvals.py approve <ID> --by <usuario>",
          "sudo /opt/ori-update/bin/ori-update-approvals.py deny <ID> --by <usuario> --note <motivo>",
          "```", ""]
    return "\n".join(L)


def deliver(cfg, payload, markdown, real):
    gov = cfg.get("governance") or {}
    if not real:
        return {"entregue": False, "motivo": "dry-run"}
    hook = gov.get("report_webhook") or ""
    if not hook:
        return {"entregue": False, "motivo": "report_webhook não configurado",
                "arquivos": payload["arquivos"]}
    body = json.dumps({"assunto": payload["assunto"], "resumo": payload["resumo"],
                       "pendentes": payload["pendentes"], "markdown": markdown,
                       "destinatario": gov.get("owner_email")},
                      ensure_ascii=False).encode("utf-8")
    try:
        req = urllib.request.Request(hook, data=body,
                                     headers={"Content-Type": "application/json"},
                                     method="POST")
        with urllib.request.urlopen(req, timeout=20) as r:
            r.read()
        return {"entregue": True, "webhook": hook}
    except Exception as exc:
        oc.audit(COMPONENT, "deliver", "error", detail=str(exc))
        return {"entregue": False, "motivo": str(exc)}


def cleanup(cfg):
    days = int((cfg.get("governance") or {}).get("retention_days", 180))
    limit = dt.date.today() - dt.timedelta(days=days)
    removed = 0
    for sub in ("reports", "audit"):
        d = oc.STATE_DIR / sub
        if not d.exists():
            continue
        for p in d.iterdir():
            if not p.is_file():
                continue
            m = re.search(r"(\d{4})-?(\d{2})-?(\d{2})", p.name)
            if not m:
                continue
            try:
                day = dt.date(int(m.group(1)), int(m.group(2)), int(m.group(3)))
            except Exception:
                continue
            if day < limit:
                p.unlink(missing_ok=True)
                removed += 1
    return removed


def main():
    ap = argparse.ArgumentParser(description="Relatório diário da rotina de atualização")
    ap.add_argument("--apply", action="store_true", help="permite entrega real")
    ap.add_argument("--send", action="store_true", help="envia ao webhook do dono")
    ap.add_argument("--hours", type=int, default=26)
    ap.add_argument("--print", action="store_true", help="imprime o relatório no stdout")
    args = ap.parse_args()

    cfg = oc.load_config()
    oc.ensure_dirs()
    real = bool(args.apply and cfg.get("mode") == "enforce" and args.send)

    rows = collect_audit(args.hours)
    reports = latest_reports(args.hours)
    resumo = summarize(rows, reports)
    pendentes = oc.pending_approvals()
    now = oc.now_local(cfg)
    janela = (oc.iso(dt.datetime.now(dt.timezone.utc) - dt.timedelta(hours=args.hours)),
              oc.iso())
    gerado_em = oc.iso(now)

    markdown = build_markdown(cfg, resumo, pendentes, janela, gerado_em)
    day = now.strftime("%Y-%m-%d")

    payload = {
        "component": COMPONENT,
        "ts": gerado_em,
        "site": cfg.get("site"),
        "assunto": f"[ORI SIEM] Relatório diário de atualização — {day}",
        "janela": {"de": janela[0], "ate": janela[1]},
        "resumo": resumo,
        "pendentes": pendentes,
        "totais": {
            "falhas": sum(len(resumo[m].get("falhas", [])) for m in MODULES),
            "atualizacoes": sum(len(resumo[m].get("atualizacoes", [])) for m in MODULES),
            "aguardando_aprovacao": len(pendentes),
        },
    }

    if real:
        d = oc.STATE_DIR / "reports"
        d.mkdir(parents=True, exist_ok=True)
        jf = d / f"daily-{day}.json"
        mf = d / f"daily-{day}.md"
        oc.write_json_atomic(jf, payload)
        mf.write_text(markdown, encoding="utf-8")
        oc.write_json_atomic(d / "daily-latest.json", payload)
        payload["arquivos"] = {"json": str(jf), "markdown": str(mf)}
        payload["entrega"] = deliver(cfg, payload, markdown, True)
        payload["limpeza_arquivos"] = cleanup(cfg)
        oc.audit(COMPONENT, "daily", "ok", totais=payload["totais"],
                 entrega=payload["entrega"])
        faltas = payload["totais"]["falhas"]
        if faltas:
            oc.notify(cfg, f"[ORI SIEM] {faltas} falha(s) na rotina de atualização",
                      markdown[:3000], severity="error", component=COMPONENT,
                      data={"totais": payload["totais"]})
    else:
        payload["entrega"] = {"entregue": False, "motivo": "dry-run (use --apply --send)"}
        oc.audit(COMPONENT, "daily", "dry_run", totais=payload["totais"])

    if args.print:
        print(markdown)
    print(json.dumps(payload, ensure_ascii=False, indent=2, default=str))
    return 0


if __name__ == "__main__":
    sys.exit(main())