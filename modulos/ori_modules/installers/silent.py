"""(f) Modo silencioso/CLI unificado do ORI SIEM (Linux e Windows).

Subcomandos:
  install    Instala (--mode full|selective; --package, --profile, --modules)
  uninstall  Remove programa e serviço; preserva dados (--purge remove tudo)
  package    Gera o descritor de pacote por cliente (JSON com hash)
  plan       Mostra a ordem de instalação sem instalar
  preflight  Executa as pré-verificações
  status     Mostra o estado de instalação

Exit codes: 0 ok | 2 seleção/descritor/pré-verificação inválida | 3 falha de instalação.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .. import installer
from ..errors import OriModulesError
from ..packaging import build_package
from ..preflight import DEFAULT_PORT, run_preflight
from ..profiles import get_profile
from ..resolver import resolve
from . import common


def cmd_install(args) -> int:
    return common.run_cli(args, args.mode)


def cmd_uninstall(args) -> int:
    try:
        res = common.uninstall(
            args.root or common.default_root(),
            purge=bool(args.purge),
            service=not args.no_service,
            dry_run=bool(args.dry_run),
        )
    except OriModulesError as exc:
        print(f"ERRO: {exc}", file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps(res, indent=2, ensure_ascii=False))
    else:
        for passo in res["steps"]:
            print(f"[{passo.get('status', ''):<9}] {passo.get('title', '')}: {passo.get('detail', '')}")
        for caminho in res.get("preserved", []):
            print(f"Preservado: {caminho}")
    return 0 if res["ok"] else 3


def cmd_package(args) -> int:
    try:
        pacote = build_package(
            client_name=args.client,
            selection=common.split_modules(args.modules),
            profile=args.profile,
            auto_include=not args.no_auto_include,
            notes=args.notes or "",
        )
    except OriModulesError as exc:
        print(f"ERRO: {exc}", file=sys.stderr)
        return 2
    destino = Path(args.out)
    destino.parent.mkdir(parents=True, exist_ok=True)
    destino.write_text(json.dumps(pacote, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    if args.json:
        print(json.dumps(pacote, indent=2, ensure_ascii=False))
    else:
        print(f"Pacote gravado: {destino}")
        print(f"Cliente: {pacote['client']['name']} ({pacote['client']['slug']})")
        print(f"Módulos: {pacote['totals']['modules']} | Tamanho: {pacote['totals']['size_mb']} MB")
        print(f"Hash (sha256): {pacote['hash']['value']}")
    return 0


def cmd_plan(args) -> int:
    try:
        selecao = common.split_modules(args.modules)
        if args.profile:
            selecao = list(get_profile(args.profile).modules) + selecao
        resultado = resolve(selecao, auto_include=not args.no_auto_include)
    except OriModulesError as exc:
        print(f"ERRO: {exc}", file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps(resultado.as_dict(), indent=2, ensure_ascii=False))
    else:
        print(" -> ".join(resultado.order))
        print(f"Módulos: {resultado.totals['modules']} | Tamanho: {resultado.totals['size_mb']} MB")
    return 0


def cmd_preflight(args) -> int:
    relatorio = run_preflight(
        args.root or common.default_root(), int(args.port),
        required_mb=float(args.required_mb), service=not args.no_service,
    )
    if args.json:
        print(json.dumps(relatorio.as_dict(), indent=2, ensure_ascii=False))
    else:
        for check in relatorio.checks:
            print(f"[{check.status:<4}] {check.title}: {check.detail}")
    return 0 if relatorio.ok else 2


def cmd_status(args) -> int:
    estado = installer.load_state(args.root or common.default_root())
    if not estado:
        print("Nenhum estado de instalação encontrado.")
        return 0
    if args.json:
        print(json.dumps(estado, indent=2, ensure_ascii=False))
        return 0
    print(f"Raiz: {estado.get('root')}")
    print(f"Atualizado: {estado.get('updated_at')}")
    for modulo_id, dados in sorted(estado.get("modules", {}).items()):
        print(f"  {modulo_id:<22}{dados.get('version', ''):<10}{dados.get('status', '')}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="ori-siem-silent",
        description="Instalador silencioso do ORI SIEM (Linux e Windows).",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("install", help="instala (completo ou seletivo)")
    common.add_install_arguments(p, with_selection=True)
    p.add_argument("--mode", choices=("full", "selective"), default="selective")
    p.set_defaults(handler=cmd_install)

    p = sub.add_parser("uninstall", help="desinstala preservando dados")
    p.add_argument("--root", default=None)
    p.add_argument("--no-service", action="store_true")
    p.add_argument("--purge", action="store_true", help="remove tudo, inclusive dados")
    p.add_argument("--dry-run", action="store_true")
    p.add_argument("--json", action="store_true")
    p.set_defaults(handler=cmd_uninstall)

    p = sub.add_parser("package", help="gera o descritor de pacote por cliente")
    p.add_argument("--client", required=True)
    p.add_argument("--profile")
    p.add_argument("--modules", nargs="*")
    p.add_argument("--no-auto-include", action="store_true")
    p.add_argument("--notes", default="")
    p.add_argument("--out", required=True)
    p.add_argument("--json", action="store_true")
    p.set_defaults(handler=cmd_package)

    p = sub.add_parser("plan", help="mostra a ordem de instalação")
    p.add_argument("--profile")
    p.add_argument("--modules", nargs="*")
    p.add_argument("--no-auto-include", action="store_true")
    p.add_argument("--json", action="store_true")
    p.set_defaults(handler=cmd_plan)

    p = sub.add_parser("preflight", help="executa as pré-verificações")
    p.add_argument("--root", default=None)
    p.add_argument("--port", type=int, default=DEFAULT_PORT)
    p.add_argument("--required-mb", type=float, default=0.0)
    p.add_argument("--no-service", action="store_true")
    p.add_argument("--json", action="store_true")
    p.set_defaults(handler=cmd_preflight)

    p = sub.add_parser("status", help="mostra o estado de instalação")
    p.add_argument("--root", default=None)
    p.add_argument("--json", action="store_true")
    p.set_defaults(handler=cmd_status)

    return parser


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)
    return args.handler(args)


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())