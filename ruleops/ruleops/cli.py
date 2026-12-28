"""Interface de linha de comando do ori_ruleops."""

import argparse
import json

from . import audit, coverage, console, db, events, operations, rules, seed
from .util import pretty


def _open(path):
    conn = db.connect(path)
    db.init_db(conn)
    return conn


def _parse_set(pairs):
    out = {}
    for pair in pairs or []:
        k, _, v = pair.partition("=")
        try:
            out[k] = json.loads(v)
        except ValueError:
            out[k] = v
    return out


def main(argv=None):
    p = argparse.ArgumentParser(prog="ruleops",
                                description="ori_ruleops: regra -> playbook + runbook")
    p.add_argument("--db", default="ruleops.sqlite3")
    sub = p.add_subparsers(dest="cmd", required=True)

    sub.add_parser("install", help="cria o banco e carrega a demonstracao")
    sub.add_parser("seed", help="carrega a demonstracao")
    sub.add_parser("list-rules")

    e = sub.add_parser("enable")
    e.add_argument("--tenant", default=seed.DEMO_TENANT)
    e.add_argument("--actor", default="adm-demo")
    e.add_argument("--rule", required=True)
    e.add_argument("--override", action="store_true")

    d = sub.add_parser("disable")
    d.add_argument("--tenant", default=seed.DEMO_TENANT)
    d.add_argument("--actor", default="adm-demo")
    d.add_argument("--rule", required=True)

    a = sub.add_parser("approve")
    a.add_argument("--tenant", default=seed.DEMO_TENANT)
    a.add_argument("--actor", default="apr-demo")
    a.add_argument("--kind", choices=["playbook", "runbook"], required=True)
    a.add_argument("--doc", required=True)
    a.add_argument("--note", default="")

    u = sub.add_parser("update-rule")
    u.add_argument("--tenant", default=seed.DEMO_TENANT)
    u.add_argument("--actor", default="adm-demo")
    u.add_argument("--rule", required=True)
    u.add_argument("--set", action="append", default=[],
                   help="campo=valor (valor em JSON ou texto)")

    for name in ("coverage", "console", "events", "verify-audit"):
        s = sub.add_parser(name)
        s.add_argument("--tenant", default=seed.DEMO_TENANT)

    args = p.parse_args(argv)
    conn = _open(args.db)
    try:
        if args.cmd in ("install", "seed"):
            out = seed.seed_demo(conn)
            out["coverage"] = coverage.coverage(conn, seed.DEMO_TENANT)
        elif args.cmd == "list-rules":
            out = rules.list_rules(conn, seed.DEMO_TENANT)
        elif args.cmd == "enable":
            out = operations.enable_rule(conn, args.tenant, args.actor,
                                         args.rule, override=args.override)
        elif args.cmd == "disable":
            out = operations.disable_rule(conn, args.tenant, args.actor, args.rule)
        elif args.cmd == "approve":
            out = operations.approve_document(conn, args.tenant, args.actor,
                                              args.kind, args.doc, args.note)
        elif args.cmd == "update-rule":
            out = operations.update_rule(conn, args.tenant, args.actor, args.rule,
                                         _parse_set(args.set))
        elif args.cmd == "coverage":
            out = coverage.coverage(conn, args.tenant)
        elif args.cmd == "console":
            out = console.render(conn, args.tenant)
        elif args.cmd == "events":
            out = events.list_events(conn, args.tenant)
        elif args.cmd == "verify-audit":
            out = {"tenant": args.tenant,
                   "chain_valid": audit.verify_chain(conn, args.tenant)}
        else:
            out = {"error": "comando desconhecido"}
        conn.commit()
        print(pretty(out))
    finally:
        conn.close()


if __name__ == "__main__":
    main()