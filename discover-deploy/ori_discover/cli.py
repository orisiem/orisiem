# ori_discover/cli.py
"""CLI do ORI DISCOVER & DEPLOY (ORI SIEM)."""
from __future__ import annotations

import argparse
import json
import os
import sys

from . import __product__, __version__
from .audit import AuditLogger, verify_audit_file
from .config import ConfigError, DiscoveryConfig
from .engine import DiscoveryEngine
from .executor import DeploymentExecutor, DeploymentError
from .inventory import InventoryStore
from .planner import DeploymentPlan, DeploymentPlanner
from .signing import ManifestError

EXIT_OK = 0
EXIT_USAGE = 2
EXIT_BLOCKED = 3


def _load_config(path):
    if path:
        return DiscoveryConfig.from_file(path)
    return DiscoveryConfig.from_env()


def _write_json(path: str, payload) -> str:
    directory = os.path.dirname(os.path.abspath(path))
    if directory:
        os.makedirs(directory, exist_ok=True)
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(payload, fh, ensure_ascii=False, indent=2, sort_keys=True, default=str)
    return path


def _print_discovery(report) -> None:
    print(f"{__product__} · ORI DISCOVER & DEPLOY {__version__}")
    print(f"Tenant: {report.tenant_id}")
    print(f"Hosts varridos: {report.scanned_hosts} | vivos: {report.alive_hosts} | "
          f"truncado: {'sim' if report.truncated else 'não'} | negados: {report.denied_targets}")
    for asset in report.assets:
        ports = ",".join(str(service.port) for service in asset.services) or "-"
        print(f" - {asset.ip:<15} {(asset.hostname or '-'):<30} "
              f"SO={asset.os_family}({asset.os_confidence:.2f}) portas={ports} "
              f"domínio={asset.domain or '-'}")


# --------------------------------------------------------------------------- #
def cmd_discover(args) -> int:
    config = _load_config(args.config)
    audit = AuditLogger(config.audit_path, tenant_id=config.tenant_id)
    inventory = InventoryStore(config.inventory_path)
    try:
        engine = DiscoveryEngine(config, inventory, audit)
        report = engine.run()
    finally:
        inventory.close()
    plan_info = None
    if args.plan_out:
        plan = DeploymentPlanner(config).plan(report.assets)
        _write_json(args.plan_out, plan.to_dict())
        plan_info = {"path": args.plan_out, "plan_id": plan.plan_id,
                     "approval_token": plan.approval_token()}
    if args.json:
        print(json.dumps({"discovery": report.to_dict(), "plan": plan_info},
                         ensure_ascii=False, indent=2, default=str))
    else:
        _print_discovery(report)
        if plan_info:
            print(f"\nPlano (dry-run) gravado em {plan_info['path']}")
            print(f"plan_id: {plan_info['plan_id']}")
            print(f"approval_token: {plan_info['approval_token']}")
    return EXIT_OK


def cmd_plan(args) -> int:
    config = _load_config(args.config)
    inventory = InventoryStore(config.inventory_path)
    try:
        assets = inventory.list(config.tenant_id)
    finally:
        inventory.close()
    plan = DeploymentPlanner(config).plan(assets)
    if args.out:
        _write_json(args.out, plan.to_dict())
    if args.json:
        print(json.dumps(plan.to_dict(), ensure_ascii=False, indent=2, default=str))
    else:
        print(f"{__product__} · Plano de implantação (DRY-RUN) — {len(plan.actions)} ativo(s)")
        print(f"plan_id: {plan.plan_id}")
        print(f"approval_token: {plan.approval_token()}")
        for action in plan.actions:
            state = "BLOQUEADO" if action.blocked else action.method
            print(f" - {action.ip:<15} {(action.hostname or '-'):<28} {state:<18} risco={action.risk}")
        if args.out:
            print(f"\nArquivo do plano: {args.out}")
        print("Aprovação humana: revise o plano e execute 'apply --approve <approval_token>' (dry-run) "
              "ou acrescente '--commit' para a execução real.")
    return EXIT_OK


def cmd_apply(args) -> int:
    with open(args.plan, "r", encoding="utf-8") as fh:
        plan = DeploymentPlan.from_dict(json.load(fh))
    config = _load_config(args.config)
    audit = AuditLogger(config.audit_path, tenant_id=plan.tenant_id)
    executor = DeploymentExecutor(config, audit)
    try:
        report = executor.apply(plan, args.approve, commit=bool(args.commit))
    except DeploymentError as exc:
        print(f"execução recusada: {exc}", file=sys.stderr)
        return EXIT_BLOCKED
    print(json.dumps(report.to_dict(), ensure_ascii=False, indent=2, default=str))
    return EXIT_OK


def cmd_inventory(args) -> int:
    config = _load_config(args.config)
    store = InventoryStore(config.inventory_path)
    try:
        if args.action == "list":
            payload = [asset.to_dict() for asset in store.list(config.tenant_id)]
        elif args.action == "stats":
            payload = store.stats(config.tenant_id)
        elif args.action == "export":
            payload = {"exported": store.export_jsonl(config.tenant_id, args.out)}
        else:
            cmdb = []
            if args.cmdb:
                with open(args.cmdb, "r", encoding="utf-8") as fh:
                    cmdb = json.load(fh)
                if isinstance(cmdb, dict):
                    cmdb = cmdb.get("assets", [])
            payload = store.reconcile(config.tenant_id, cmdb)
    finally:
        store.close()
    print(json.dumps(payload, ensure_ascii=False, indent=2, default=str))
    return EXIT_OK


def cmd_audit(args) -> int:
    result = verify_audit_file(args.file)
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return EXIT_OK if result["ok"] else EXIT_BLOCKED


# --------------------------------------------------------------------------- #
def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="ori-discover",
                                     description=f"{__product__} · ORI DISCOVER & DEPLOY {__version__}")
    parser.add_argument("--version", action="version", version=f"{__product__} {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--config", default=os.environ.get("ORI_DISCOVER_CONFIG"),
                        help="arquivo JSON de configuração (padrão: variáveis ORI_DISCOVER_*)")

    discover = sub.add_parser("discover", parents=[common], help="executa a descoberta nas redes autorizadas")
    discover.add_argument("--json", action="store_true")
    discover.add_argument("--plan-out", help="grava o plano de implantação em dry-run")

    plan = sub.add_parser("plan", parents=[common], help="gera plano a partir do inventário")
    plan.add_argument("--out", help="arquivo JSON do plano")
    plan.add_argument("--json", action="store_true")

    apply = sub.add_parser("apply", parents=[common], help="aplica um plano (dry-run por padrão)")
    apply.add_argument("--plan", required=True)
    apply.add_argument("--approve", required=True, help="approval_token do plano revisado")
    apply.add_argument("--commit", action="store_true", help="execução real (exige travas de ambiente)")

    inventory = sub.add_parser("inventory", parents=[common], help="consulta o inventário descoberto")
    inventory.add_argument("action", choices=["list", "stats", "export", "reconcile"])
    inventory.add_argument("--cmdb", help="JSON com registros do CMDB para reconciliação")
    inventory.add_argument("--out", help="destino do export JSONL")

    audit = sub.add_parser("audit", help="verifica a trilha de auditoria")
    audit.add_argument("action", choices=["verify"])
    audit.add_argument("--file", default="var/ori_audit.jsonl")

    return parser


def main(argv=None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    handlers = {"discover": cmd_discover, "plan": cmd_plan, "apply": cmd_apply,
                "inventory": cmd_inventory, "audit": cmd_audit}
    try:
        return handlers[args.command](args)
    except (ConfigError, ManifestError, ValueError, FileNotFoundError) as exc:
        print(f"erro: {exc}", file=sys.stderr)
        return EXIT_USAGE


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())