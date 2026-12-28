"""CLI do ORI VULN REMEDIATION.

Todos os comandos de operacao exigem --tenant, --actor e --role.
`plan-execute` e dry-run por padrao; `--real` so passa com aprovacao valida.
"""
from __future__ import annotations

import argparse
import copy
import dataclasses as dc
import json
import os
import sys

from . import adapter
from . import audit as A
from . import rbac
from .agent import FakeOriAgent
from .approvals import ApprovalError, ApprovalService
from .audit import AuditLog
from .executor import (ExecutorError, RemediationExecutor,
                       hydrate_config_steps)
from .governance import GovernanceError, GovernanceService
from .mitigation import MITIGATION_TYPES, MitigationError, MitigationService
from .models import FindingRef, Role
from .planner import ACTION_APPLY, ACTION_SNAPSHOT, RemediationPlanner
from .policy import CanaryPolicy, MaintenanceWindow, PlanPolicy, PolicyError
from .rbac import AccessDenied, Permission
from .report import collect_cycle, to_csv, to_json, to_markdown, write_report
from .resolver import FixResolver
from .retest import RetestError, RetestService
from .rollback import RollbackError, RollbackService
from .store import Store
from .vault import VaultError, validate_ref
from .version import VERSION

ROLE_CHOICES = [role.value for role in Role]


def _data_path(name: str) -> str:
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    return os.path.join(root, "data", "fixdb", name)


def _err(message: str) -> int:
    print(f"erro: {message}", file=sys.stderr)
    return 2


def _out(payload) -> int:
    print(json.dumps(payload, ensure_ascii=False, indent=1, sort_keys=True))
    return 0


def _load_json(path: str):
    with open(path, "r", encoding="utf-8") as fh:
        return json.load(fh)


def _findings_from_file(path: str) -> list:
    raw = _load_json(path)
    if isinstance(raw, dict):
        raw = raw.get("achados") or raw.get("findings") or []
    return [FindingRef.from_scanner(dict(d)) for d in raw]


def _seed_agent(plan: dict, applied: bool = False) -> FakeOriAgent:
    """Agente falso semeado com o estado do plano (execucao ou rollback)."""
    hosts: dict = {}
    for step in plan.get("steps") or []:
        if step.get("action") != ACTION_APPLY:
            continue
        host = step.get("host")
        if not host:
            continue
        state = hosts.setdefault(host, {"os": "", "packages": {}, "config": {}})
        rollback = step.get("rollback") or {}
        if step.get("kind") == "config":
            chave = step.get("config_key") or rollback.get("chave") or ""
            anterior = rollback.get("valor_anterior") or ""
            if anterior == "valor_anterior_desconhecido":
                anterior = ""
            valor = ((step.get("config_value") or step.get("to_version") or "")
                     if applied else anterior)
            if chave:
                state["config"][chave] = valor
        else:
            pacote = step.get("package") or ""
            if pacote:
                state["packages"][pacote] = (
                    (step.get("to_version") or "") if applied
                    else (step.get("from_version") or ""))
    agent = FakeOriAgent(hosts=hosts)
    if applied:
        for step in plan.get("steps") or []:
            if step.get("action") == ACTION_SNAPSHOT and step.get("snapshot_id"):
                host = step.get("host")
                agent.state.setdefault(host, {"os": "", "packages": {},
                                              "config": {}, "snapshots": {}})
                agent.state[host].setdefault("snapshots", {})[
                    step["snapshot_id"]] = copy.deepcopy(agent.state[host])
    return agent


# ---------------------------------------------------------------- comandos
def cmd_init(args) -> int:
    store = Store(args.db)
    AuditLog(store).record(action="sistema.inicializado", actor="cli",
                           detail={"db": args.db, "versao": VERSION})
    print(f"banco inicializado em {args.db} (versao {VERSION})")
    return 0


def cmd_host_add(args) -> int:
    store = Store(args.db)
    audit = AuditLog(store)
    try:
        rbac.require(args.role, Permission.HOST_MANAGE)
    except AccessDenied as exc:
        audit.record(action=A.A_ACCESS_DENIED, actor=args.actor, role=args.role,
                     tenant_id=args.tenant, detail={"motivo": str(exc)})
        return _err(str(exc))
    if args.credential_ref:
        try:
            validate_ref(args.credential_ref)
        except VaultError as exc:
            return _err(f"credencial invalida: {exc}")
    doc = {
        "id": args.host, "host": args.host, "tenant_id": args.tenant,
        "asset_id": args.asset_id, "os_family": args.os_family,
        "package_manager": args.package_manager,
        "criticality": args.criticality, "exposure": args.exposure,
        "group": args.group, "credential_ref": args.credential_ref,
        "snapshot_supported": not args.no_snapshot,
        "enabled": not args.disabled,
        "packages": _load_json(args.packages_json) if args.packages_json else {},
        "config": _load_json(args.config_json) if args.config_json else {},
    }
    store.put(args.tenant, "host", doc, args.host)
    audit.record(action=A.A_HOST_CHANGE, actor=args.actor, role=args.role,
                 tenant_id=args.tenant, subject=args.host,
                 detail={"grupo": args.group, "habilitado": doc["enabled"]})
    return _out({"host": args.host, "grupo": args.group,
                 "habilitado": doc["enabled"]})


def cmd_plan_build(args) -> int:
    store = Store(args.db)
    audit = AuditLog(store)
    try:
        rbac.require(args.role, Permission.PLAN_CREATE)
    except AccessDenied as exc:
        audit.record(action=A.A_ACCESS_DENIED, actor=args.actor, role=args.role,
                     tenant_id=args.tenant, detail={"motivo": str(exc)})
        return _err(str(exc))

    reader = None
    try:
        if args.scanner_db:
            reader = adapter.ScannerReader(args.scanner_db)
            findings = [FindingRef.from_scanner(d)
                        for d in reader.findings(args.tenant)]
        elif args.findings_file:
            findings = _findings_from_file(args.findings_file)
        else:
            return _err("informe --scanner-db ou --findings-file")
    except (adapter.AdapterError, OSError, ValueError) as exc:
        return _err(str(exc))

    if args.finding:
        wanted = set(args.finding)
        findings = [f for f in findings if f.id in wanted]
    if not findings:
        return _err("nenhum achado selecionado para o plano")

    inventory = adapter.load_inventory(store, args.tenant, reader=reader)
    try:
        resolver = FixResolver(args.catalog or _data_path("fixes.json"))
        intel_path = args.intel or _data_path("intel.example.json")
        if os.path.isfile(intel_path):
            resolver.set_intel(_load_json(intel_path))
    except (OSError, ValueError) as exc:
        return _err(f"catalogo/intel invalido: {exc}")

    try:
        window = None
        if args.window_start or args.window_end:
            window = MaintenanceWindow(
                weekdays=tuple(args.weekdays or (0, 1, 2, 3, 4)),
                start=args.window_start or "22:00",
                end=args.window_end or "05:00", tz=args.tz or "-03:00")
        policy = PlanPolicy(
            max_hosts_por_lote=args.max_hosts_por_lote,
            exigir_snapshot=not args.no_snapshot,
            exigir_aprovacao=True,
            parar_em_falha=True,
            permitir_reboot=args.permitir_reboot,
            dry_run=not args.allow_real,
            pilot_percent=args.pilot_percent,
            window=window,
            canary=CanaryPolicy(mode=args.canary_mode, hosts=args.canary_hosts,
                                percent=args.canary_percent,
                                max_hosts=args.canary_max))
        planner = RemediationPlanner(policy, resolver)
        plan = planner.build_plan(findings, inventory, resolver=resolver,
                                  policy=policy, actor=args.actor,
                                  title=args.title or "")
    except (PolicyError, Exception) as exc:
        if isinstance(exc, (PolicyError,)):
            return _err(f"politica invalida: {exc}")
        raise

    plan_dict = dc.asdict(plan)
    try:
        hydrate_config_steps(plan_dict, findings, resolver)
    except ExecutorError as exc:
        return _err(str(exc))
    store.put(args.tenant, "plan", plan_dict, plan_dict["id"])
    audit.record(action=A.A_PLAN_CREATED, actor=args.actor, role=args.role,
                 tenant_id=args.tenant, subject=plan_dict["id"],
                 detail={"status": plan_dict["status"],
                         "passos": len(plan_dict.get("steps") or []),
                         "bloqueios": len((plan_dict.get("risk") or {}).get("bloqueios", []))})
    return _out({
        "plan_id": plan_dict["id"], "status": plan_dict["status"],
        "passos": len(plan_dict.get("steps") or []),
        "bloqueios": (plan_dict.get("risk") or {}).get("bloqueios", []),
        "avisos": (plan_dict.get("risk") or {}).get("avisos", []),
        "mitigacoes": (plan_dict.get("risk") or {}).get("mitigacoes", []),
        "grupos": (plan_dict.get("risk") or {}).get("grupos", {}),
        "digest": plan_dict.get("digest"),
    })


def cmd_plan_submit(args) -> int:
    store = Store(args.db)
    try:
        plan = ApprovalService(store).submit(args.tenant, args.plan, args.actor,
                                             args.role)
    except (ApprovalError, AccessDenied) as exc:
        return _err(str(exc))
    return _out({"plan_id": args.plan, "status": plan.get("status"),
                 "digest": plan.get("digest")})


def cmd_plan_approve(args) -> int:
    store = Store(args.db)
    try:
        record = ApprovalService(store).approve(
            args.tenant, args.plan, args.actor, args.role,
            comment=args.comment or "")
    except (ApprovalError, AccessDenied) as exc:
        return _err(str(exc))
    return _out({"approval_id": record["id"], "decision": record["decision"],
                 "expira_em": record.get("expires_at")})


def cmd_plan_reject(args) -> int:
    store = Store(args.db)
    try:
        record = ApprovalService(store).reject(
            args.tenant, args.plan, args.actor, args.role,
            reason=args.reason or "")
    except (ApprovalError, AccessDenied) as exc:
        return _err(str(exc))
    return _out({"approval_id": record["id"], "decision": record["decision"],
                 "motivo": record.get("comment", "")})


def cmd_plan_execute(args) -> int:
    store = Store(args.db)
    plan = store.get(args.tenant, "plan", args.plan)
    if plan is None:
        return _err(f"plano {args.plan} nao encontrado")
    if args.real:
        agent = _seed_agent(plan, applied=False)
        dry = False
    else:
        agent = FakeOriAgent()
        dry = True
    executor = RemediationExecutor(store, agent)
    try:
        execution = executor.run(args.tenant, args.plan, args.actor,
                                 role=args.role, dry_run=dry,
                                 auto_rollback=not args.no_auto_rollback)
    except (ExecutorError, AccessDenied) as exc:
        return _err(f"execucao recusada: {exc}")
    return _out({
        "execution_id": execution["id"], "modo": execution["mode"],
        "status": execution["status"],
        "hosts": execution.get("host_status", {}),
        "abortado": execution.get("aborted_reason", ""),
        "rollbacks": [{"host": r.get("host"), "status": r.get("status")}
                      for r in execution.get("rollbacks", [])],
    })


def cmd_plan_rollback(args) -> int:
    store = Store(args.db)
    plan = store.get(args.tenant, "plan", args.plan)
    if plan is None:
        return _err(f"plano {args.plan} nao encontrado")
    agent = _seed_agent(plan, applied=True)
    service = RollbackService(store, agent)
    try:
        if args.host:
            records = [service.rollback_host(
                args.tenant, plan, args.host, actor=args.actor, role=args.role,
                reason=args.reason or "rollback manual")]
        else:
            records = service.rollback_plan(
                args.tenant, args.plan, args.actor, args.role,
                reason=args.reason or "rollback manual")
    except (RollbackError, AccessDenied) as exc:
        return _err(str(exc))
    return _out([{"host": r.get("host"), "status": r.get("status"),
                  "motivo": r.get("motivo", ""),
                  "passos": len(r.get("results") or [])} for r in records])


def cmd_retest_schedule(args) -> int:
    store = Store(args.db)
    try:
        record = RetestService(store).schedule(
            args.tenant, args.plan, args.actor, note=args.note or "")
    except RetestError as exc:
        return _err(str(exc))
    return _out({"verification_id": record["id"], "status": record["status"]})


def cmd_retest_register(args) -> int:
    store = Store(args.db)
    updater = None
    findings: list = []
    try:
        if args.scanner_db:
            reader = adapter.ScannerReader(args.scanner_db)
            findings = reader.findings(args.tenant)
            updater = adapter.make_finding_updater(args.scanner_db)
        elif args.findings_file:
            findings = _load_json(args.findings_file)
            if isinstance(findings, dict):
                findings = findings.get("achados") or findings.get("findings") or []
        else:
            return _err("informe --scanner-db ou --findings-file")
    except (adapter.AdapterError, OSError, ValueError) as exc:
        return _err(str(exc))
    service = RetestService(store, finding_updater=updater)
    try:
        record = service.register_result(
            args.tenant, args.plan, args.scan_id, findings, args.actor,
            note=args.note or "")
    except RetestError as exc:
        return _err(str(exc))
    return _out({"verification_id": record["id"], "status": record["status"],
                 "scan_id": record["scan_id"],
                 "confirmado": record["confirmed"],
                 "resolvidos": record.get("resolved", []),
                 "reabertos": record.get("reopened", [])})


def cmd_mitigation_create(args) -> int:
    store = Store(args.db)
    updater = adapter.make_finding_updater(args.scanner_db) if args.scanner_db else None
    service = MitigationService(store, finding_updater=updater)
    try:
        doc = service.create(
            args.tenant, finding_ids=args.finding, host=args.host,
            tipo=args.tipo, description=args.description,
            justification=args.justification, actor=args.actor,
            role=args.role, owner=args.owner or "",
            expires_days=args.expires_days, expires_at=args.expires_at,
            controls=args.controls or [], accepted_risk=args.accepted_risk)
    except (MitigationError, AccessDenied) as exc:
        return _err(str(exc))
    return _out({"mitigation_id": doc["id"], "status": doc["status"],
                 "expires_at": doc["expires_at"],
                 "accepted_risk": doc["accepted_risk"]})


def cmd_mitigation_approve(args) -> int:
    store = Store(args.db)
    updater = adapter.make_finding_updater(args.scanner_db) if args.scanner_db else None
    service = MitigationService(store, finding_updater=updater)
    try:
        doc = service.approve(args.tenant, args.id, args.actor, args.role,
                              accept_risk=True if args.accept_risk else None,
                              comment=args.comment or "")
    except (MitigationError, AccessDenied) as exc:
        return _err(str(exc))
    return _out({"mitigation_id": doc["id"], "status": doc["status"],
                 "aprovado_por": doc["approved_by"],
                 "aceite_risco": doc["accepted_risk"],
                 "aceite_por": doc["accepted_by"],
                 "expires_at": doc["expires_at"]})


def cmd_mitigation_expire_scan(args) -> int:
    store = Store(args.db)
    updater = adapter.make_finding_updater(args.scanner_db) if args.scanner_db else None
    service = MitigationService(store, finding_updater=updater)
    try:
        expired = service.expire_scan(args.tenant, actor=args.actor,
                                      role=args.role)
    except (MitigationError, AccessDenied) as exc:
        return _err(str(exc))
    return _out({"expiradas": expired, "total": len(expired)})


def cmd_mitigation_list(args) -> int:
    store = Store(args.db)
    service = MitigationService(store)
    try:
        rbac.require(args.role, Permission.PLAN_VIEW)
    except AccessDenied as exc:
        return _err(str(exc))
    items = service.list(args.tenant, status=args.status, host=args.host)
    return _out([{"id": m.get("id"), "host": m.get("host"),
                  "tipo": m.get("tipo"), "status": m.get("status"),
                  "expires_at": m.get("expires_at")} for m in items])


def cmd_gov_dashboard(args) -> int:
    store = Store(args.db)
    findings = None
    try:
        if args.scanner_db:
            findings = adapter.ScannerReader(args.scanner_db).findings(args.tenant)
        payload = GovernanceService(store).dashboard(
            args.tenant, actor=args.actor, role=args.role, findings=findings,
            expiring_days=args.expiring_days)
    except (GovernanceError, AccessDenied, adapter.AdapterError) as exc:
        return _err(str(exc))
    return _out(payload)


def cmd_report(args) -> int:
    store = Store(args.db)
    findings = None
    try:
        rbac.require(args.role, Permission.PLAN_VIEW)
        if args.scanner_db:
            findings = adapter.ScannerReader(args.scanner_db).findings(args.tenant)
    except (AccessDenied, adapter.AdapterError) as exc:
        return _err(str(exc))
    cycle = collect_cycle(store, args.tenant, plan_id=args.plan or None,
                          findings=findings)
    fmt = args.format
    if args.out:
        write_report(args.out, cycle, fmt)
        print(f"relatorio gravado em {args.out}")
        return 0
    if fmt == "json":
        print(to_json(cycle))
    elif fmt == "csv":
        print(to_csv(cycle), end="")
    else:
        print(to_markdown(cycle), end="")
    return 0


def cmd_audit(args) -> int:
    store = Store(args.db)
    if args.verify:
        ok, total, bad = store.audit_verify()
        print(json.dumps({"integridade": ok, "registros": total,
                          "primeiro_invalido": bad}))
        return 0 if ok else 1
    for row in store.audit_rows(tenant_id=args.tenant, limit=args.limit):
        print(f"{row['seq']:>5} {row['ts']} {row['actor']:<10} "
              f"{(row['role'] or '-'):<9} {row['action']:<26} {row['subject']}")
    return 0


# ----------------------------------------------------------------- parser
def add_identity(parser) -> None:
    parser.add_argument("--tenant", required=True)
    parser.add_argument("--actor", required=True)
    parser.add_argument("--role", required=True, choices=ROLE_CHOICES)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="ori_vulnfix",
        description="ORI VULN REMEDIATION — remediacao assistida")
    parser.add_argument("--db", default="ori_vulnfix.db")
    parser.add_argument("--version", action="version", version=VERSION)
    sub = parser.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("init", help="inicializa o banco")
    p.set_defaults(func=cmd_init)

    p = sub.add_parser("host-add", help="cadastra ativo gerenciavel")
    add_identity(p)
    p.add_argument("--host", required=True)
    p.add_argument("--asset-id")
    p.add_argument("--os-family", default="linux")
    p.add_argument("--package-manager", default="apt")
    p.add_argument("--criticality", default="medium")
    p.add_argument("--exposure", default="internal")
    p.add_argument("--group", default="producao",
                   choices=["canario", "piloto", "producao"])
    p.add_argument("--credential-ref")
    p.add_argument("--no-snapshot", action="store_true")
    p.add_argument("--disabled", action="store_true")
    p.add_argument("--packages-json", help="JSON {pacote: versao} do host")
    p.add_argument("--config-json", help="JSON {chave: valor} do host")
    p.set_defaults(func=cmd_host_add)

    p = sub.add_parser("plan-build", help="monta plano a partir dos achados")
    add_identity(p)
    p.add_argument("--scanner-db", help="banco do ori_vulnscan (somente leitura)")
    p.add_argument("--findings-file", help="JSON com lista de achados")
    p.add_argument("--finding", action="append",
                   help="id de achado a incluir (repetivel)")
    p.add_argument("--catalog", help="catalogo de correcoes (JSON)")
    p.add_argument("--intel", help="inteligencia CVE/KEV/EPSS (JSON)")
    p.add_argument("--title", default="")
    p.add_argument("--max-hosts-por-lote", type=int, default=10)
    p.add_argument("--canary-mode", default="hosts",
                   choices=["hosts", "percent"])
    p.add_argument("--canary-hosts", type=int, default=1)
    p.add_argument("--canary-percent", type=int, default=10)
    p.add_argument("--canary-max", type=int, default=5)
    p.add_argument("--pilot-percent", type=int, default=20)
    p.add_argument("--window-start")
    p.add_argument("--window-end")
    p.add_argument("--weekdays", type=int, nargs="*")
    p.add_argument("--tz", default="-03:00")
    p.add_argument("--permitir-reboot", action="store_true")
    p.add_argument("--no-snapshot", action="store_true")
    p.add_argument("--allow-real", action="store_true",
                   help="permite execucao real (padrao: dry-run)")
    p.set_defaults(func=cmd_plan_build)

    p = sub.add_parser("plan-submit", help="submete plano para aprovacao")
    add_identity(p)
    p.add_argument("--plan", required=True)
    p.set_defaults(func=cmd_plan_submit)

    p = sub.add_parser("plan-approve", help="aprova plano (approver/admin)")
    add_identity(p)
    p.add_argument("--plan", required=True)
    p.add_argument("--comment", default="")
    p.set_defaults(func=cmd_plan_approve)

    p = sub.add_parser("plan-reject", help="rejeita plano (approver/admin)")
    add_identity(p)
    p.add_argument("--plan", required=True)
    p.add_argument("--reason", required=True)
    p.set_defaults(func=cmd_plan_reject)

    p = sub.add_parser("plan-execute",
                       help="executa plano (dry-run padrao; --real exige aprovacao)")
    add_identity(p)
    p.add_argument("--plan", required=True)
    p.add_argument("--real", action="store_true",
                   help="execucao real pelo adaptador (exige aprovacao valida)")
    p.add_argument("--no-auto-rollback", action="store_true")
    p.set_defaults(func=cmd_plan_execute)

    p = sub.add_parser("plan-rollback", help="reverte hosts executados")
    add_identity(p)
    p.add_argument("--plan", required=True)
    p.add_argument("--host")
    p.add_argument("--reason", default="")
    p.set_defaults(func=cmd_plan_rollback)

    p = sub.add_parser("retest-schedule", help="agenda re-teste")
    add_identity(p)
    p.add_argument("--plan", required=True)
    p.add_argument("--note", default="")
    p.set_defaults(func=cmd_retest_schedule)

    p = sub.add_parser("retest-register",
                       help="registra resultado do novo scan (fecha/reabre)")
    add_identity(p)
    p.add_argument("--plan", required=True)
    p.add_argument("--scan-id", required=True)
    p.add_argument("--scanner-db")
    p.add_argument("--findings-file")
    p.add_argument("--note", default="")
    p.set_defaults(func=cmd_retest_register)

    p = sub.add_parser("mitigation-create", help="cria mitigacao (sem patch)")
    add_identity(p)
    p.add_argument("--finding", action="append", required=True)
    p.add_argument("--host", required=True)
    p.add_argument("--tipo", required=True, choices=list(MITIGATION_TYPES))
    p.add_argument("--description", required=True)
    p.add_argument("--justification", required=True)
    p.add_argument("--owner", default="")
    p.add_argument("--expires-days", type=int)
    p.add_argument("--expires-at")
    p.add_argument("--controls", action="append")
    p.add_argument("--accepted-risk", action="store_true")
    p.add_argument("--scanner-db")
    p.set_defaults(func=cmd_mitigation_create)

    p = sub.add_parser("mitigation-approve", help="aprova mitigacao")
    add_identity(p)
    p.add_argument("--id", required=True)
    p.add_argument("--accept-risk", action="store_true")
    p.add_argument("--comment", default="")
    p.add_argument("--scanner-db")
    p.set_defaults(func=cmd_mitigation_approve)

    p = sub.add_parser("mitigation-expire-scan",
                       help="expira mitigacoes vencidas e reabre achados")
    add_identity(p)
    p.add_argument("--scanner-db")
    p.set_defaults(func=cmd_mitigation_expire_scan)

    p = sub.add_parser("mitigation-list", help="lista mitigacoes do tenant")
    add_identity(p)
    p.add_argument("--status")
    p.add_argument("--host")
    p.set_defaults(func=cmd_mitigation_list)

    p = sub.add_parser("gov-dashboard", help="dashboard de governanca do tenant")
    add_identity(p)
    p.add_argument("--scanner-db")
    p.add_argument("--expiring-days", type=int, default=7)
    p.set_defaults(func=cmd_gov_dashboard)

    p = sub.add_parser("report", help="relatorio do ciclo de remediacao")
    add_identity(p)
    p.add_argument("--format", default="md", choices=["json", "csv", "md"])
    p.add_argument("--out")
    p.add_argument("--plan")
    p.add_argument("--scanner-db")
    p.set_defaults(func=cmd_report)

    p = sub.add_parser("audit", help="trilha de auditoria")
    p.add_argument("--verify", action="store_true")
    p.add_argument("--tenant")
    p.add_argument("--limit", type=int, default=50)
    p.set_defaults(func=cmd_audit)
    return parser


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)
    return int(args.func(args) or 0)


if __name__ == "__main__":
    sys.exit(main())