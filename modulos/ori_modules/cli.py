"""(f) CLI de instalação seletiva do ORI SIEM.

Comandos:
  list       Lista os módulos do catálogo (filtra por categoria/tipo).
  show       Detalha um módulo: manifesto, dependências e quem depende dele.
  profiles   Lista os perfis prontos.
  plan       Resolve uma seleção/perfil e mostra a ordem de instalação.
  validate   Valida uma seleção/perfil (exit 2 se inconsistente).
  package    Monta o descritor JSON do pacote por cliente.
  install    Instala por descritor (--package) ou tudo (--full).
  state      Mostra o estado de instalação de uma raiz.

Exit codes: 0 sucesso | 2 seleção/descritor inválido | 3 falha de instalação.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import installer
from .errors import OriModulesError, ProfileError, ResolutionError
from .packaging import build_package, verify_package
from .profiles import get_profile, list_profiles
from .registry import REGISTRY, get_module, list_modules
from .resolver import resolve, validate_selection
from .version import __version__


def _split_modules(valores) -> list:
    saida = []
    for valor in valores or ():
        saida.extend(parte.strip() for parte in str(valor).split(",") if parte.strip())
    return saida


def _selecao_de(args) -> list:
    selecao = []
    if getattr(args, "profile", None):
        selecao.extend(get_profile(args.profile).modules)
    selecao.extend(_split_modules(getattr(args, "modules", None)))
    return selecao


def cmd_list(args) -> int:
    modulos = list_modules(REGISTRY, category=args.category, tier=args.tier)
    if args.installed:
        estado = installer.load_state(args.root)
        instalados = set((estado or {}).get("modules", {}).keys())
        modulos = [m for m in modulos if m.id in instalados]
    if args.json:
        print(json.dumps([m.to_dict() for m in modulos], indent=2, ensure_ascii=False))
        return 0
    print(f"{'ID':<22}{'TIPO':<10}{'CATEGORIA':<14}{'VERSÃO':<10}{'MB':>8}  REQUER")
    for m in modulos:
        requer = ",".join(m.requires) or "-"
        print(
            f"{m.id:<22}{m.tier:<10}{m.category:<14}{m.version:<10}"
            f"{m.size_mb:>8.1f}  {requer}"
        )
    print(f"\nTotal: {len(modulos)} módulo(s)")
    return 0


def cmd_show(args) -> int:
    modulo = get_module(args.id)
    dependentes = sorted(
        m.id for m in REGISTRY.values() if modulo.id in m.requires
    )
    dados = modulo.to_dict()
    dados["required_by"] = dependentes
    dados["suggested_for"] = sorted(
        m.id for m in REGISTRY.values() if modulo.id in m.optional_requires
    )
    print(json.dumps(dados, indent=2, ensure_ascii=False))
    return 0


def cmd_profiles(args) -> int:
    for perfil in list_profiles():
        print(f"{perfil.id:<20}{perfil.name}")
        print(f"{'':<20}{perfil.description}")
        print(f"{'':<20}{len(perfil.modules)} módulo(s) declarados")
        print()
    return 0


def cmd_plan(args) -> int:
    selecao = _selecao_de(args)
    try:
        resultado = resolve(selecao, auto_include=not args.no_auto_include)
    except (ResolutionError, ProfileError) as erro:
        print(f"ERRO: {erro}", file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps(resultado.as_dict(), indent=2, ensure_ascii=False))
        return 0
    print("Ordem de instalação:")
    for indice, modulo in enumerate(resultado.modules, start=1):
        marca = " (núcleo)" if modulo.is_core else ""
        print(f"{indice:>2}. {modulo.id:<22}{modulo.version:<10}{modulo.size_mb:>8.1f} MB{marca}")
    totais = resultado.totals
    print(f"\nMódulos: {totais['modules']} | Tamanho estimado: {totais['size_mb']} MB")
    if resultado.auto_included:
        print("Incluídos automaticamente: " + ", ".join(resultado.auto_included))
    if resultado.recommended:
        print(
            "Recomendados (opcionais, não incluídos): "
            + ", ".join(f"{m} (sugerido por {w})" for m, w in resultado.recommended)
        )
    for aviso in resultado.warnings:
        print(f"AVISO: {aviso}")
    return 0


def cmd_validate(args) -> int:
    selecao = _selecao_de(args)
    resultado = validate_selection(selecao, auto_include=not args.no_auto_include)
    if not resultado["ok"]:
        print(f"SELEÇÃO INVÁLIDA ({resultado['type']}): {resultado['message']}", file=sys.stderr)
        return 2
    resolvido = resultado["result"]
    print("SELEÇÃO VÁLIDA")
    print("Ordem: " + " -> ".join(resolvido.order))
    print(f"Módulos: {resolvido.totals['modules']} | Tamanho: {resolvido.totals['size_mb']} MB")
    return 0


def cmd_package(args) -> int:
    try:
        descritor = build_package(
            client_name=args.client,
            selection=_split_modules(args.modules),
            profile=args.profile,
            auto_include=not args.no_auto_include,
            notes=args.notes or "",
        )
    except (OriModulesError, ProfileError) as erro:
        print(f"ERRO: {erro}", file=sys.stderr)
        return 2
    destino = Path(args.out)
    destino.parent.mkdir(parents=True, exist_ok=True)
    destino.write_text(
        json.dumps(descritor, indent=2, ensure_ascii=False, sort_keys=False) + "\n",
        encoding="utf-8",
    )
    totais = descritor["totals"]
    print(f"Pacote gravado: {destino}")
    print(f"Cliente: {descritor['client']['name']} ({descritor['client']['slug']})")
    print(f"Perfil: {descritor['profile']}")
    print(f"Módulos: {totais['modules']} | Tamanho estimado: {totais['size_mb']} MB")
    print(f"Hash (sha256): {descritor['hash']['value']}")
    return 0


def cmd_install(args) -> int:
    if not args.package and not args.full:
        print("ERRO: informe --package <arquivo.json> ou --full", file=sys.stderr)
        return 2
    try:
        if args.package:
            relatorio = installer.install_from_package(
                args.package, args.root, payload_dir=args.payload_dir,
                dry_run=args.dry_run, force=args.force,
            )
        else:
            relatorio = installer.install_full(
                args.root, payload_dir=args.payload_dir,
                dry_run=args.dry_run, force=args.force,
            )
    except (OriModulesError,) as erro:
        print(f"ERRO: {erro}", file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps(relatorio.as_dict(), indent=2, ensure_ascii=False))
    else:
        modo = "simulação" if relatorio.dry_run else "execução"
        print(f"Instalação ({relatorio.mode}, {modo})")
        if relatorio.client:
            print(f"Cliente: {relatorio.client}")
        if relatorio.package_hash:
            print(f"Hash do pacote: {relatorio.package_hash}")
        print(f"Ordem: {' -> '.join(relatorio.order)}")
        for item in relatorio.installed:
            print(f"  + {item['id']} [{item.get('status')}]")
        for item in relatorio.skipped:
            print(f"  = {item['id']} (pulado: {item['reason']})")
        for item in relatorio.failed:
            print(f"  ! {item['id']} (falha: {item['error']})")
        for mensagem in relatorio.messages:
            print(f"AVISO: {mensagem}")
        print(f"Estado: {relatorio.state_path}")
    return 0 if relatorio.ok else 3


def cmd_state(args) -> int:
    estado = installer.load_state(args.root)
    if not estado:
        print("Nenhum estado de instalação encontrado nessa raiz.")
        return 0
    print(json.dumps(estado, indent=2, ensure_ascii=False))
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="ori-modules",
        description=f"ORI MÓDULOS {__version__} — instalação seletiva do ORI SIEM",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("list", help="lista módulos do catálogo")
    p.add_argument("--category")
    p.add_argument("--tier", choices=("core", "opcional"))
    p.add_argument("--installed", action="store_true", help="apenas módulos já instalados")
    p.add_argument("--root", default="/opt/ori-siem")
    p.add_argument("--json", action="store_true")
    p.set_defaults(handler=cmd_list)

    p = sub.add_parser("show", help="detalha um módulo")
    p.add_argument("id")
    p.set_defaults(handler=cmd_show)

    p = sub.add_parser("profiles", help="lista perfis prontos")
    p.set_defaults(handler=cmd_profiles)

    for nome, ajuda in (("plan", "mostra a ordem de instalação"), ("validate", "valida uma seleção")):
        p = sub.add_parser(nome, help=ajuda)
        p.add_argument("--profile")
        p.add_argument("--modules", nargs="*")
        p.add_argument("--no-auto-include", action="store_true")
        if nome == "plan":
            p.add_argument("--json", action="store_true")
        p.set_defaults(handler=cmd_plan if nome == "plan" else cmd_validate)

    p = sub.add_parser("package", help="monta o descritor de pacote por cliente")
    p.add_argument("--client", required=True)
    p.add_argument("--profile")
    p.add_argument("--modules", nargs="*")
    p.add_argument("--no-auto-include", action="store_true")
    p.add_argument("--notes", default="")
    p.add_argument("--out", required=True)
    p.set_defaults(handler=cmd_package)

    p = sub.add_parser("install", help="instala por descritor ou tudo")
    p.add_argument("--package")
    p.add_argument("--full", action="store_true")
    p.add_argument("--root", default="/opt/ori-siem")
    p.add_argument("--payload-dir")
    p.add_argument("--dry-run", action="store_true")
    p.add_argument("--force", action="store_true")
    p.add_argument("--json", action="store_true")
    p.set_defaults(handler=cmd_install)

    p = sub.add_parser("state", help="mostra o estado de instalação")
    p.add_argument("--root", default="/opt/ori-siem")
    p.set_defaults(handler=cmd_state)

    return parser


def main(argv=None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return args.handler(args)


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())