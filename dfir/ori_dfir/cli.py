# ori_dfir/cli.py
"""CLI do ORI DFIR (somente stdlib)."""
from __future__ import annotations

import argparse
import json
import sys

from . import evidence as evd
from . import findings as fnd
from . import report as rep
from .acquisition import PLANS, complete_plan_item, create_plan
from .ioc import export_cti, scan_case_events, scan_evidence_text
from .parsers import parse_evidence
from .store import Store
from .timeline import build_super_timeline, timeline_stats, timeline_to_csv
from .version import MODULE_NAME, __version__


def _case(store, args):
    return store.find_case(args.tenant, args.case)


def cmd_case_new(store, args):
    case = store.create_case(args.tenant, args.code, args.title, args.description or "", args.actor)
    print(json.dumps(case, ensure_ascii=False, indent=2))


def cmd_member_set(store, args):
    case = _case(store, args)
    row = store.add_member(args.tenant, case["id"], args.actor, args.user, args.role)
    print(json.dumps(row, ensure_ascii=False))


def cmd_evidence_add(store, args):
    case = _case(store, args)
    rec = evd.register_evidence(
        store, tenant_id=args.tenant, case_id=case["id"], actor=args.actor, path=args.path,
        label=args.label, source_type=args.source_type, origin=args.origin,
        collector=args.collector, collected_at_utc=args.collected_at, notes=args.notes or "",
    )
    print(json.dumps(rec, ensure_ascii=False, indent=2))


def cmd_evidence_verify(store, args):
    case = _case(store, args)
    res = evd.verify_evidence(store, tenant_id=args.tenant, case_id=case["id"], actor=args.actor,
                              evidence_id=args.evidence, reason=args.reason or "reverificacao")
    print(json.dumps(res, ensure_ascii=False))


def cmd_custody(store, args):
    case = _case(store, args)
    res = evd.get_custody_trail(store, tenant_id=args.tenant, case_id=case["id"],
                                actor=args.actor, evidence_id=args.evidence)
    print(json.dumps(res, ensure_ascii=False, indent=2))


def cmd_hold(store, args):
    case = _case(store, args)
    if args.release:
        res = evd.release_legal_hold(store, tenant_id=args.tenant, case_id=case["id"],
                                     actor=args.actor, reason=args.reason)
    else:
        res = evd.set_legal_hold(store, tenant_id=args.tenant, case_id=case["id"],
                                 actor=args.actor, reason=args.reason)
    print(json.dumps(res, ensure_ascii=False, indent=2))


def cmd_plan_new(store, args):
    case = _case(store, args)
    plan = create_plan(store, tenant_id=args.tenant, case_id=case["id"], actor=args.actor,
                       source_type=args.source_type, method=args.method or "")
    print(json.dumps(plan, ensure_ascii=False, indent=2))


def cmd_plan_item(store, args):
    case = _case(store, args)
    plan = complete_plan_item(store, tenant_id=args.tenant, case_id=case["id"], actor=args.actor,
                              plan_id=args.plan, item_key=args.item, done=not args.undo,
                              note=args.note or "")
    print(json.dumps(plan, ensure_ascii=False, indent=2))


def cmd_parse(store, args):
    case = _case(store, args)
    options = json.loads(args.options) if args.options else {}
    res = parse_evidence(
        store, tenant_id=args.tenant, case_id=case["id"], actor=args.actor,
        evidence_id=args.evidence, parser_kind=args.parser,
        tz_offset_minutes=args.tz, default_year=args.year, options=options, dedupe=not args.no_dedupe,
    )
    print(json.dumps(res, ensure_ascii=False, indent=2))


def cmd_timeline(store, args):
    case = _case(store, args)
    rows = build_super_timeline(
        store, tenant_id=args.tenant, case_id=case["id"], actor=args.actor,
        start_utc=args.start, end_utc=args.end, entity=args.entity,
        source_type=args.source_type, action_prefix=args.action, limit=args.limit,
    )
    if args.csv:
        print(timeline_to_csv(rows), end="")
    elif args.json:
        print(json.dumps(rows, ensure_ascii=False, indent=2))
    else:
        st = timeline_stats(rows)
        print(f"{st['count']} eventos | {st['first_utc']} -> {st['last_utc']} | fontes={st['sources']}")
        for r in rows:
            print(f"{r['timestamp_utc']} [{r['source_type']}] {r['entity']} {r['action']} {r['description'][:120]}")


def cmd_iocs(store, args):
    case = _case(store, args)
    if args.scan_events:
        print(json.dumps({"new": scan_case_events(store, tenant_id=args.tenant, case_id=case["id"],
                                                  actor=args.actor)}, ensure_ascii=False))
    elif args.scan_evidence:
        print(json.dumps({"new": scan_evidence_text(store, tenant_id=args.tenant, case_id=case["id"],
                                                    actor=args.actor, evidence_id=args.scan_evidence)},
                         ensure_ascii=False))
    elif args.export:
        print(json.dumps(export_cti(store, tenant_id=args.tenant, case_id=case["id"], actor=args.actor),
                         ensure_ascii=False, indent=2))
    else:
        print(json.dumps(store.list_iocs(case["id"]), ensure_ascii=False, indent=2))


def cmd_finding_new(store, args):
    case = _case(store, args)
    citations = []
    for spec in args.cite or []:
        parts = spec.split(":", 3)
        cite = {"evidence_id": parts[0]}
        if len(parts) > 1 and parts[1]:
            cite["event_id"] = int(parts[1])
        if len(parts) > 2 and parts[2]:
            cite["timestamp_utc"] = parts[2]
        if len(parts) > 3 and parts[3]:
            cite["note"] = parts[3]
        citations.append(cite)
    res = fnd.create_finding(
        store, tenant_id=args.tenant, case_id=case["id"], actor=args.actor, title=args.title,
        severity=args.severity, description=args.desc, citations=citations,
    )
    print(json.dumps(res, ensure_ascii=False, indent=2))


def cmd_annotation(store, args):
    case = _case(store, args)
    aid = fnd.add_annotation(store, tenant_id=args.tenant, case_id=case["id"], actor=args.actor,
                             text=args.text, evidence_id=args.evidence or "", event_id=args.event)
    print(json.dumps({"annotation_id": aid}, ensure_ascii=False))


def cmd_report_draft(store, args):
    case = _case(store, args)
    res = rep.create_report_draft(
        store, tenant_id=args.tenant, case_id=case["id"], actor=args.actor,
        summary=args.summary or "", methodology=args.methodology or "",
        conclusions=args.conclusions or "", notes=args.notes or "",
    )
    if args.out:
        with open(args.out, "w", encoding="utf-8") as fh:
            fh.write(res["html"])
        res.pop("html")
    print(json.dumps(res, ensure_ascii=False, indent=2))


def cmd_report_approve(store, args):
    case = _case(store, args)
    r = rep.approve_report(store, tenant_id=args.tenant, case_id=case["id"], actor=args.actor,
                           report_id=args.report, notes=args.notes or "")
    r.pop("html")
    print(json.dumps(r, ensure_ascii=False, indent=2))


def cmd_report_issue(store, args):
    case = _case(store, args)
    r = rep.issue_report(store, tenant_id=args.tenant, case_id=case["id"], actor=args.actor,
                         report_id=args.report)
    if args.out:
        with open(args.out, "w", encoding="utf-8") as fh:
            fh.write(r["html"])
        r.pop("html")
    print(json.dumps(r, ensure_ascii=False, indent=2))


def build_parser():
    ap = argparse.ArgumentParser(prog="ori-dfir", description=f"{MODULE_NAME} v{__version__}")
    ap.add_argument("--db", default="ori_dfir.db")
    ap.add_argument("--tenant", default="default")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("case-new"); p.add_argument("--code", required=True); p.add_argument("--title", required=True)
    p.add_argument("--description"); p.add_argument("--actor", required=True); p.set_defaults(fn=cmd_case_new)

    p = sub.add_parser("member-set"); p.add_argument("--case", required=True); p.add_argument("--user", required=True)
    p.add_argument("--role", required=True); p.add_argument("--actor", required=True); p.set_defaults(fn=cmd_member_set)

    p = sub.add_parser("evidence-add"); p.add_argument("--case", required=True); p.add_argument("--actor", required=True)
    p.add_argument("--path", required=True); p.add_argument("--label", required=True)
    p.add_argument("--source-type", required=True, choices=sorted(PLANS))
    p.add_argument("--origin", required=True); p.add_argument("--collector", required=True)
    p.add_argument("--collected-at", required=True); p.add_argument("--notes")
    p.set_defaults(fn=cmd_evidence_add)

    p = sub.add_parser("evidence-verify"); p.add_argument("--case", required=True); p.add_argument("--actor", required=True)
    p.add_argument("--evidence", required=True); p.add_argument("--reason"); p.set_defaults(fn=cmd_evidence_verify)

    p = sub.add_parser("custody"); p.add_argument("--case", required=True); p.add_argument("--actor", required=True)
    p.add_argument("--evidence", required=True); p.set_defaults(fn=cmd_custody)

    p = sub.add_parser("hold"); p.add_argument("--case", required=True); p.add_argument("--actor", required=True)
    p.add_argument("--reason", required=True); p.add_argument("--release", action="store_true"); p.set_defaults(fn=cmd_hold)

    p = sub.add_parser("plan-new"); p.add_argument("--case", required=True); p.add_argument("--actor", required=True)
    p.add_argument("--source-type", required=True, choices=sorted(PLANS)); p.add_argument("--method")
    p.set_defaults(fn=cmd_plan_new)

    p = sub.add_parser("plan-item"); p.add_argument("--case", required=True); p.add_argument("--actor", required=True)
    p.add_argument("--plan", required=True, type=int); p.add_argument("--item", required=True)
    p.add_argument("--note"); p.add_argument("--undo", action="store_true"); p.set_defaults(fn=cmd_plan_item)

    p = sub.add_parser("parse"); p.add_argument("--case", required=True); p.add_argument("--actor", required=True)
    p.add_argument("--evidence", required=True); p.add_argument("--parser", required=True)
    p.add_argument("--tz", type=int, default=0); p.add_argument("--year", type=int)
    p.add_argument("--options"); p.add_argument("--no-dedupe", action="store_true"); p.set_defaults(fn=cmd_parse)

    p = sub.add_parser("timeline"); p.add_argument("--case", required=True); p.add_argument("--actor", required=True)
    p.add_argument("--start"); p.add_argument("--end"); p.add_argument("--entity"); p.add_argument("--source-type")
    p.add_argument("--action"); p.add_argument("--limit", type=int)
    p.add_argument("--csv", action="store_true"); p.add_argument("--json", action="store_true")
    p.set_defaults(fn=cmd_timeline)

    p = sub.add_parser("iocs"); p.add_argument("--case", required=True); p.add_argument("--actor", required=True)
    p.add_argument("--scan-events", action="store_true"); p.add_argument("--scan-evidence")
    p.add_argument("--export", action="store_true"); p.set_defaults(fn=cmd_iocs)

    p = sub.add_parser("finding-new"); p.add_argument("--case", required=True); p.add_argument("--actor", required=True)
    p.add_argument("--title", required=True); p.add_argument("--severity", required=True)
    p.add_argument("--desc", required=True); p.add_argument("--cite", action="append")
    p.set_defaults(fn=cmd_finding_new)

    p = sub.add_parser("annotation"); p.add_argument("--case", required=True); p.add_argument("--actor", required=True)
    p.add_argument("--text", required=True); p.add_argument("--evidence"); p.add_argument("--event", type=int)
    p.set_defaults(fn=cmd_annotation)

    p = sub.add_parser("report-draft"); p.add_argument("--case", required=True); p.add_argument("--actor", required=True)
    p.add_argument("--summary"); p.add_argument("--methodology"); p.add_argument("--conclusions")
    p.add_argument("--notes"); p.add_argument("--out"); p.set_defaults(fn=cmd_report_draft)

    p = sub.add_parser("report-approve"); p.add_argument("--case", required=True); p.add_argument("--actor", required=True)
    p.add_argument("--report", required=True, type=int); p.add_argument("--notes"); p.set_defaults(fn=cmd_report_approve)

    p = sub.add_parser("report-issue"); p.add_argument("--case", required=True); p.add_argument("--actor", required=True)
    p.add_argument("--report", required=True, type=int); p.add_argument("--out"); p.set_defaults(fn=cmd_report_issue)
    return ap


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)
    with Store(args.db) as store:
        try:
            args.fn(store, args)
        except Exception as exc:  # noqa: BLE001 - CLI reporta erro de dominio de forma legivel
            print(f"ERRO: {exc}", file=sys.stderr)
            return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())