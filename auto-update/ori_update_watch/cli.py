"""Interface de linha de comando: check, plan, impact, apply, downgrade,
snapshot, status, rollback."""

from __future__ import annotations

import argparse
import getpass
import json
import sys
from types import SimpleNamespace

from .applier import Applier, ApprovalRequired, BackupManager, SubprocessStepExecutor
from .audit import AuditChain
from .checker import Checker
from .config import Config
from .downgrade import build_downgrade_plan
from .health import LinuxHealthProbes
from .impact import analyze_impact, render_impact_text
from .releases import DowngradeBlocked, UnknownRelease
from .snapshot import SnapshotError, SnapshotManager
from .status import should_show_banner, write_status
from .system_linux import SystemInspector
from .transports import SubprocessTransport


def build_runtime(config: Config) -> SimpleNamespace:
    transport = SubprocessTransport()
    audit = AuditChain(config.audit_path, tenant_id=config.tenant_id)
    inspector = SystemInspector(transport)
    probes = LinuxHealthProbes(transport, config.root, config.runtime_state_path)
    backups = BackupManager(
        config.root, config.backups_dir, config.tenant_id, config.backup_paths
    )
    snapshots = SnapshotManager(
        config.root,
        config.snapshots_dir,
        config.tenant_id,
        targets=config.snapshot_targets or None,
        space_factor=config.snapshot_space_factor,
        keep_min=config.snapshot_keep_min,
        min_free_mb=config.snapshot_min_free_mb,
    )
    executor = SubprocessStepExecutor(transport, config)
    applier = Applier(
        config,
        audit,
        executor,
        backups,
        health_collector=probes.collect,
        snapshots=snapshots,
    )
    checker = Checker(config, inspector, probes, audit)
    return SimpleNamespace(
        transport=transport,
        audit=audit,
        inspector=inspector,
        probes=probes,
        backups=backups,
        snapshots=snapshots,
        executor=executor,
        applier=applier,
        checker=checker,
    )


def _approver(args) -> str:
    return (getattr(args, "approver", "") or "").strip() or getpass.getuser()


def _print_check(result, as_json: bool) -> None:
    if as_json:
        print(json.dumps(result.to_dict(), indent=2, ensure_ascii=False))
        return
    print(f"Versao atual .......: {result.current_version}")
    print(f"Versao disponivel ..: {result.available_version}")
    print(f"Achados ............: {len(result.findings)}")
    print(f"Risco do plano .....: {result.plan.risk}")
    print(f"Janela estimada ....: {result.plan.estimated_minutes:.1f} min")
    print(f"Bump previsto ......: {result.plan.bump or 'nenhum'}")
    for item in result.plan.items[:20]:
        print(f"  [{item.phase}/{item.severity}] {item.description}")
    if len(result.plan.items) > 20:
        print(f"  ... e mais {len(result.plan.items) - 20} itens")


def _print_plan(plan, as_json: bool) -> None:
    if as_json:
        print(json.dumps(plan.to_dict(), indent=2, ensure_ascii=False))
        return
    print(f"Direcao .....: {plan.direction}")
    print(f"Alvo ........: {plan.target_version or '-'}")
    print(f"Risco .......: {plan.risk}")
    print(f"Janela ......: {plan.estimated_minutes:.1f} min")
    print(f"Bump ........: {plan.bump or 'nenhum'}")
    for idx, item in enumerate(plan.items, start=1):
        marca = "auto" if item.executable else "manual"
        print(
            f"{idx:02d}. [{item.phase}] {item.severity} {item.component} "
            f"({marca}) - {item.description}"
        )
    if plan.impact:
        print()
        print(render_impact_text(plan.impact))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="ori-update",
        description="ORI SIEM - verificador de atualizacoes e gerador de versao",
    )
    parser.add_argument("--config", help="arquivo de configuracao JSON")
    parser.add_argument("--root", help="diretorio raiz da instalacao")
    sub = parser.add_subparsers(dest="command", required=True)

    p_check = sub.add_parser("check", help="verificacao somente leitura (dry-run)")
    p_check.add_argument("--write-status", action="store_true")
    p_check.add_argument("--json", action="store_true")

    p_plan = sub.add_parser("plan", help="monta o plano ordenado com analise de impacto")
    p_plan.add_argument("--json", action="store_true")

    p_impact = sub.add_parser("impact", help="analise de impacto pre-instalacao")
    p_impact.add_argument("--to", required=True, dest="target")
    p_impact.add_argument("--json", action="store_true")

    p_apply = sub.add_parser("apply", help="aplica o plano aprovado (snapshot obrigatorio)")
    p_apply.add_argument("--approve", action="store_true")
    p_apply.add_argument("--approver", default="")
    p_apply.add_argument("--note", default="")
    p_apply.add_argument("--manual-major", action="store_true")

    p_down = sub.add_parser("downgrade", help="reverte para uma versao anterior")
    p_down.add_argument("--to", required=True, dest="target")
    p_down.add_argument("--approve", action="store_true")
    p_down.add_argument("--approver", default="")
    p_down.add_argument("--note", default="")
    p_down.add_argument("--plan-only", action="store_true")
    p_down.add_argument("--json", action="store_true")

    p_snap = sub.add_parser("snapshot", help="lista, cria ou verifica snapshots")
    p_snap.add_argument("--list", action="store_true")
    p_snap.add_argument("--verify", default="")
    p_snap.add_argument("--create", action="store_true")
    p_snap.add_argument("--json", action="store_true")

    p_status = sub.add_parser("status", help="mostra o update-status.json")
    p_status.add_argument("--json", action="store_true")

    p_rb = sub.add_parser("rollback", help="restaura um snapshot/backup")
    p_rb.add_argument("--backup", required=True)
    p_rb.add_argument("--approve", action="store_true")
    p_rb.add_argument("--approver", default="")

    args = parser.parse_args(argv)
    config = (
        Config.load(args.config)
        if args.config
        else Config.default(args.root or "/opt/ori-siem")
    )
    runtime = build_runtime(config)

    if args.command == "check":
        result = runtime.checker.run()
        status = result.to_status(config)
        if args.write_status:
            write_status(config.status_path, status)
        _print_check(result, args.json)
        print(f"Banner ativo .......: {'sim' if should_show_banner(status) else 'nao'}")
        return 0

    if args.command == "plan":
        result = runtime.checker.run()
        _print_plan(result.plan, args.json)
        return 0

    if args.command == "impact":
        impact = analyze_impact(config, args.target)
        if args.json:
            print(json.dumps(impact, indent=2, ensure_ascii=False))
        else:
            print(render_impact_text(impact), end="")
        return 0

    if args.command == "apply":
        if not args.approve:
            print(
                "Aplicacao recusada: informe --approve. Nenhuma acao automatica e permitida.",
                file=sys.stderr,
            )
            return 2
        result = runtime.checker.run()
        try:
            apply_result = runtime.applier.apply(
                result.plan,
                approver=_approver(args),
                note=args.note,
                manual_major=args.manual_major,
            )
        except ApprovalRequired as exc:
            print(str(exc), file=sys.stderr)
            return 2
        status = result.to_status(config)
        write_status(config.status_path, status)
        print(json.dumps(apply_result.to_dict(), indent=2, ensure_ascii=False))
        if apply_result.status == "aplicado":
            return 0
        return 6 if apply_result.status == "abortado" else 3

    if args.command == "downgrade":
        try:
            plan = build_downgrade_plan(config, args.target)
        except UnknownRelease as exc:
            print(str(exc), file=sys.stderr)
            return 4
        except DowngradeBlocked as exc:
            print(str(exc), file=sys.stderr)
            return 5

        if args.plan_only:
            _print_plan(plan, args.json)
            return 0
        if not args.approve:
            print(
                "Downgrade recusado: informe --approve. Nenhuma acao automatica e permitida.",
                file=sys.stderr,
            )
            return 2
        try:
            apply_result = runtime.applier.downgrade(
                args.target, approver=_approver(args), note=args.note
            )
        except (ApprovalRequired, DowngradeBlocked, UnknownRelease) as exc:
            print(str(exc), file=sys.stderr)
            return 5
        print(json.dumps(apply_result.to_dict(), indent=2, ensure_ascii=False))
        if apply_result.status == "aplicado":
            return 0
        return 6 if apply_result.status == "abortado" else 3

    if args.command == "snapshot":
        if args.verify:
            try:
                manifest = runtime.snapshots.verify(args.verify)
            except SnapshotError as exc:
                print(f"snapshot invalido: {exc}", file=sys.stderr)
                return 7
            print(
                f"snapshot {manifest.get('snapshot_id')} integro: "
                f"{manifest.get('files_total')} arquivos, "
                f"{manifest.get('total_bytes')} bytes"
            )
            return 0
        if args.create:
            snap_id = runtime.applier._snapshot_id()
            try:
                manifest = runtime.snapshots.create(
                    snap_id,
                    version=(
                        config.version_file.read_text(encoding="utf-8").strip()
                        if config.version_file.exists()
                        else ""
                    ),
                )
                runtime.snapshots.verify(snap_id)
            except SnapshotError as exc:
                print(str(exc), file=sys.stderr)
                return 6
            print(json.dumps(manifest, indent=2, ensure_ascii=False))
            return 0
        infos = runtime.snapshots.list()
        if args.json:
            print(json.dumps([i.to_dict() for i in infos], indent=2, ensure_ascii=False))
        else:
            for info in infos:
                print(
                    f"{info.snapshot_id}  versao={info.version or '-'}  "
                    f"arquivos={info.files}  bytes={info.total_bytes}  {info.created_at}"
                )
            if not infos:
                print("nenhum snapshot registrado")
        return 0

    if args.command == "status":
        path = config.status_path
        if not path.exists():
            print("update-status.json ausente; execute 'ori-update check --write-status'.")
            return 0
        data = json.loads(path.read_text(encoding="utf-8"))
        if args.json:
            print(json.dumps(data, indent=2, ensure_ascii=False))
        else:
            print(f"Versao atual ......: {data.get('current_version')}")
            print(f"Versao disponivel .: {data.get('available_version')}")
            print(f"Atualizacao .......: {data.get('update_available')}")
            print(f"Achados ...........: {(data.get('counts') or {}).get('total', 0)}")
        return 0

    if args.command == "rollback":
        if not args.approve:
            print("Rollback recusado: informe --approve.", file=sys.stderr)
            return 2
        try:
            result = runtime.applier.rollback(args.backup, _approver(args))
        except ApprovalRequired as exc:
            print(str(exc), file=sys.stderr)
            return 2
        print(json.dumps(result.to_dict(), indent=2, ensure_ascii=False))
        return 0

    return 1


if __name__ == "__main__":
    sys.exit(main())