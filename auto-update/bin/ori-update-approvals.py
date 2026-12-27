#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""ORI SIEM · Fila de aprovações humanas da rotina de atualização.

Uso:
  ori-update-approvals.py list [--json]
  ori-update-approvals.py show <ID>
  ori-update-approvals.py approve <ID> --by <usuario> [--note "..."]
  ori-update-approvals.py deny    <ID> --by <usuario> [--note "..."]
  ori-update-approvals.py expire              # marca vencidas como expiradas
  ori-update-approvals.py audit <ID>          # histórico do pedido
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "lib"))
import ori_common as oc  # noqa: E402

COMPONENT = "approvals"


def is_approver(cfg, who):
    allowed = (cfg.get("governance") or {}).get("approvers") or []
    return not allowed or who in allowed or who == "root"


def expire_all():
    data = oc.load_approvals()
    now = oc.iso()
    n = 0
    for rec in data["requests"].values():
        if rec.get("status") == "pending" and rec.get("expires_at", "") < now:
            rec["status"] = "expired"
            n += 1
    if n:
        oc.save_approvals(data)
    return n


def main():
    ap = argparse.ArgumentParser(description="Fila de aprovações da rotina ORI SIEM")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p_list = sub.add_parser("list")
    p_list.add_argument("--json", action="store_true")
    p_list.add_argument("--all", action="store_true")

    p_show = sub.add_parser("show")
    p_show.add_argument("id")

    for name in ("approve", "deny"):
        p = sub.add_parser(name)
        p.add_argument("id")
        p.add_argument("--by", required=True)
        p.add_argument("--note", default="")

    sub.add_parser("expire")

    p_aud = sub.add_parser("audit")
    p_aud.add_argument("id")

    args = ap.parse_args()
    cfg = oc.load_config()
    oc.ensure_dirs()

    if args.cmd == "expire":
        n = expire_all()
        print(json.dumps({"expiradas": n}))
        return 0

    if args.cmd == "list":
        expire_all()
        data = oc.load_approvals()
        recs = list(data["requests"].values())
        if not args.all:
            recs = [r for r in recs if r.get("status") == "pending"]
        recs.sort(key=lambda r: r.get("created_at", ""), reverse=True)
        if args.json:
            print(json.dumps({"total": len(recs), "requests": recs},
                             ensure_ascii=False, indent=2))
            return 0
        if not recs:
            print("Nenhuma aprovação pendente.")
            return 0
        print(f"{'ID':<22} {'STATUS':<10} {'COMPONENTE':<12} {'AÇÃO':<16} EXPIRA EM")
        for r in recs:
            print(f"{r['id']:<22} {r.get('status',''):<10} {r.get('component',''):<12} "
                  f"{r.get('action',''):<16} {r.get('expires_at','')}")
        return 0

    if args.cmd == "show":
        rec = oc.load_approvals()["requests"].get(args.id)
        if not rec:
            print(json.dumps({"erro": f"pedido '{args.id}' não encontrado"}))
            return 1
        print(json.dumps(rec, ensure_ascii=False, indent=2))
        return 0

    if args.cmd in ("approve", "deny"):
        if not is_approver(cfg, args.by):
            print(json.dumps({"erro": f"'{args.by}' não está na lista de aprovadores"}))
            oc.audit(COMPONENT, args.cmd, "denied", approval_id=args.id, by=args.by)
            return 2
        rec = oc.decide_approval(args.id, args.cmd, args.by, args.note)
        if not rec:
            print(json.dumps({"erro": f"pedido '{args.id}' não encontrado"}))
            return 1
        if rec.get("status") in ("approved", "denied"):
            oc.audit(COMPONENT, args.cmd, rec["status"], approval_id=args.id,
                     by=args.by, note=args.note,
                     component=rec.get("component"), action=rec.get("action"))
            oc.notify(cfg, f"[ORI SIEM] Aprovação {rec['status']}: {rec.get('action')}",
                      f"Pedido {args.id} ({rec.get('component')}) decidido por {args.by}.",
                      severity="info", component=COMPONENT,
                      data={"approval_id": args.id, "decisao": rec["status"]})
        print(json.dumps(rec, ensure_ascii=False, indent=2))
        return 0

    if args.cmd == "audit":
        hits = [r for r in oc.read_audit() if r.get("approval_id") == args.id]
        print(json.dumps({"total": len(hits), "eventos": hits},
                         ensure_ascii=False, indent=2))
        return 0

    return 0


if __name__ == "__main__":
    sys.exit(main())