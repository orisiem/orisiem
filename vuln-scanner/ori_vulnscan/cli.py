# ori_vulnscan/cli.py
"""CLI do ORI VULN SCANNER."""
from __future__ import annotations

import argparse
import json
import sys

from . import audit as A
from .audit import AuditLog
from .engine import ScanEngine
from .findings import FindingService
from .intel import IntelStore
from .models import (Criticality, Exposure, Policy, Target, Tenant, new_id)
from .report import to_csv, to_json, to_markdown, write_report
from .store import Store
from .version import VERSION


def _store(args) -> Store:
    return Store(args.db)


def _tenant_id(store: Store, ref: str) -> str:
    doc = store.get("_", "tenant", ref)
    if doc and ref.startswith("ten_"):
        return ref
    for tenant in store.list("_", "tenant"):  # tenants vivem em escopo proprio
        if tenant["name"].lower() == ref.lower():
            return tenant["id"]
    return ref


def _resolve_tenant(store: Store, ref: str) -> str:
    for tenant_doc in store.list(ref, "tenant"):
        if tenant_doc["id"] == ref:
            return ref
    for tenant_doc in store.list("__root__", "tenant"):
        if tenant_doc["id"] == ref or tenant_doc["name"].lower() == ref.lower():
            return tenant_doc["id"]
    raise SystemExit(f"tenant nao encontrado: {ref}")


def cmd_init(args):
    store = _store(args)
    store.audit_append(tenant_id=None, actor="cli", action="sistema.inicializado",
                       detail={"db": args.db, "versao": VERSION})
    print(f"banco inicializado em {args.db} (versao {VERSION})")


def cmd_tenant_add(args):
    store = _store(args)
    tenant = Tenant(id=new_id("ten"), name=args.name)
    store.put(tenant.id, "tenant", {"id": tenant.id, "name": tenant.name,
                                    "created_at": tenant.created_at}, tenant.id)
    store.put("__root__", "tenant", {"id": tenant.id, "name": tenant.name,
                                     "created_at": tenant.created_at}, tenant.id)
    store.audit_append(tenant_id=tenant.id, actor="cli", action="tenant.criado",
                       subject=tenant.id, detail={"nome": tenant.name})
    print(json.dumps({"tenant_id": tenant.id, "name": tenant.name}))


def cmd_target_add(args):
    store = _store(args)
    tenant_id = _resolve_tenant(store, args.tenant)
    target = Target(
        id=new_id("tgt"), tenant_id=tenant_id, value=args.value,
        authorization_ref=args.authorization_ref or "", authorized=bool(args.authorized),
        asset_id=args.asset_id,
        criticality=(args.criticality or Criticality.MEDIUM.value),
        exposure=(args.exposure or Exposure.INTERNAL.value),
        tags=args.tag or [],
    )
    store.put(tenant_id, "target", target.__dict__, target.id)
    store.audit_append(tenant_id=tenant_id, actor="cli", action="alvo.criado",
                       subject=target.id, detail={"valor": target.value,
                                                  "autorizacao": target.authorization_ref})
    print(json.dumps({"target_id": target.id, "value": target.value}))


def _parse_intensity(items) -> dict:
    intensity = {"max_hosts": 64, "port_rate": 100, "burst": 20, "timeout_s": 1.5}
    for item in items or []:
        name, _, value = item.partition("=")
        if name in ("max_hosts", "port_rate", "burst"):
            intensity[name] = int(value)
        elif name == "timeout_s":
            intensity[name] = float(value)
    return intensity


def cmd_policy_set(args):
    store = _store(args)
    tenant_id = _resolve_tenant(store, args.tenant)
    policy_id = args.id or new_id("pol")
    window = None
    if args.window:
        start, _, end = args.window.partition("-")
        window = {"start": start, "end": end, "weekdays": args.weekdays or [0, 1, 2, 3, 4, 5, 6],
                  "tz": args.tz or "-03:00"}
    policy = Policy(
        id=policy_id, tenant_id=tenant_id, name=args.name,
        authorized_networks=args.authorized_net or [],
        exclusions=args.exclude or [],
        ports=[int(p) for p in args.port] if args.port else Policy(id="", tenant_id="").ports,
        scan_window=window,
        intensity=_parse_intensity(args.intensity),
        credentialed=bool(args.credentialed),
        credential_ref=args.credential_ref,
    )
    store.put(tenant_id, "policy", policy.__dict__, policy_id)
    store.audit_append(tenant_id=tenant_id, actor="cli", action=A.A_POLICY_CHANGE,
                       subject=policy_id, detail={"nome": policy.name,
                                                  "redes": policy.authorized_networks})
    print(json.dumps({"policy_id": policy_id, "name": policy.name}))


def cmd_intel_load(args):
    store = _store(args)
    intel = IntelStore()
    loaded = 0
    if args.nvd:
        loaded += intel.load_nvd_feed(args.nvd)
    if args.kev:
        loaded += intel.load_kev_feed(args.kev)
    if args.epss:
        loaded += intel.load_epss_csv(args.epss)
    intel.save_dir(args.dir)
    store.audit_append(tenant_id=None, actor="cli", action=A.A_INTEL_LOAD,
                       detail={"dir": args.dir, "registros": loaded})
    print(json.dumps({"dir": args.dir, "registros": loaded}))


def cmd_scan_run(args):
    store = _store(args)
    tenant_id = _resolve_tenant(store, args.tenant)
    intel = IntelStore(args.intel_dir) if args.intel_dir else IntelStore()
    engine = ScanEngine(store, intel=intel)
    result = engine.run(tenant_id, args.policy, target_ids=args.target or None,
                        actor=args.actor, force_window=args.force_window,
                        dry_run=args.dry_run)
    print(json.dumps({
        "scan_id": result.scan_id, "status": result.status,
        "hosts": result.hosts, "servicos": len(result.services),
        "novos": result.findings_new, "atualizados": result.findings_updated,
        "resolvidos": result.findings_resolved,
    }, ensure_ascii=False, indent=1))


def cmd_findings_list(args):
    store = _store(args)
    tenant_id = _resolve_tenant(store, args.tenant)
    service = FindingService(store, AuditLog(store))
    items = service.list(tenant_id, status=args.status, tier=args.tier)
    for f in items:
        print(f"{f['priority_tier']} {f['priority_score']:>5} {f['severity']:<8} "
              f"{f['status']:<12} {f['host']}:{f['port']} {f['title'][:70]}")


def cmd_finding_transition(args):
    store = _store(args)
    tenant_id = _resolve_tenant(store, args.tenant)
    service = FindingService(store, AuditLog(store))
    finding = service.transition(tenant_id, args.id, args.to, args.actor,
                                 justification=args.justification, note=args.note or "")
    print(json.dumps({"id": finding["id"], "status": finding["status"]}))


def cmd_report(args):
    store = _store(args)
    tenant_id = _resolve_tenant(store, args.tenant)
    service = FindingService(store, AuditLog(store))
    items = service.list(tenant_id)
    overdue = service.sla_overdue(tenant_id)
    content = {"json": to_json, "csv": to_csv, "md": to_markdown}[args.format](
        items, tenant_id, overdue) if args.format == "json" else (
        to_csv(items) if args.format == "csv" else to_markdown(items, tenant_id, overdue))
    if args.out:
        write_report(args.out, items, args.format, tenant_id, overdue)
        print(f"relatorio gravado em {args.out}")
    else:
        print(content)


def cmd_audit(args):
    store = _store(args)
    if args.verify:
        ok, total, bad = store.audit_verify()
        print(json.dumps({"integridade": ok, "registros": total, "primeiro_invalido": bad}))
        return 0 if ok else 1
    for row in store.audit_rows(tenant_id=args.tenant, limit=args.limit):
        print(f"{row['seq']:>5} {row['ts']} {row['actor']:<10} {row['action']:<24} "
              f"{row['subject']}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="ori_vulnscan",
                                     description="ORI VULN SCANNER — varredura de vulnerabilidades")
    parser.add_argument("--db", default="ori_vulnscan.db")
    parser.add_argument("--version", action="version", version=VERSION)
    sub = parser.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("init"); p.set_defaults(func=cmd_init)

    p = sub.add_parser("tenant-add")
    p.add_argument("--name", required=True); p.set_defaults(func=cmd_tenant_add)

    p = sub.add_parser("target-add")
    p.add_argument("--tenant", required=True); p.add_argument("--value", required=True)
    p.add_argument("--authorization-ref"); p.add_argument("--authorized", action="store_true")
    p.add_argument("--asset-id"); p.add_argument("--criticality")
    p.add_argument("--exposure"); p.add_argument("--tag", action="append")
    p.set_defaults(func=cmd_target_add)

    p = sub.add_parser("policy-set")
    p.add_argument("--tenant", required=True); p.add_argument("--name", default="padrao")
    p.add_argument("--id"); p.add_argument("--authorized-net", action="append")
    p.add_argument("--exclude", action="append"); p.add_argument("--port", action="append")
    p.add_argument("--window"); p.add_argument("--weekdays", type=int, nargs="*")
    p.add_argument("--tz"); p.add_argument("--intensity", action="append")
    p.add_argument("--credentialed", action="store_true")
    p.add_argument("--credential-ref")
    p.set_defaults(func=cmd_policy_set)

    p = sub.add_parser("intel-load")
    p.add_argument("--nvd"); p.add_argument("--kev"); p.add_argument("--epss")
    p.add_argument("--dir", default="data/intel"); p.set_defaults(func=cmd_intel_load)

    p = sub.add_parser("scan-run")
    p.add_argument("--tenant", required=True); p.add_argument("--policy", required=True)
    p.add_argument("--target", action="append"); p.add_argument("--actor", default="cli")
    p.add_argument("--intel-dir"); p.add_argument("--force-window", action="store_true")
    p.add_argument("--dry-run", action="store_true")
    p.set_defaults(func=cmd_scan_run)

    p = sub.add_parser("findings-list")
    p.add_argument("--tenant", required=True); p.add_argument("--status"); p.add_argument("--tier")
    p.set_defaults(func=cmd_findings_list)

    p = sub.add_parser("finding-transition")
    p.add_argument("--tenant", required=True); p.add_argument("--id", required=True)
    p.add_argument("--to", required=True); p.add_argument("--actor", default="cli")
    p.add_argument("--justification"); p.add_argument("--note")
    p.set_defaults(func=cmd_finding_transition)

    p = sub.add_parser("report")
    p.add_argument("--tenant", required=True); p.add_argument("--format", default="md",
                                                            choices=["json", "csv", "md"])
    p.add_argument("--out"); p.set_defaults(func=cmd_report)

    p = sub.add_parser("audit")
    p.add_argument("--verify", action="store_true"); p.add_argument("--tenant")
    p.add_argument("--limit", type=int, default=50); p.set_defaults(func=cmd_audit)
    return parser


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)
    result = args.func(args)
    return int(result or 0)


if __name__ == "__main__":
    sys.exit(main())