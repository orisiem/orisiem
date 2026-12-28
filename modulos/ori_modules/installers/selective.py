"""(2) Instalador SELETIVO do ORI SIEM — usa o resolvedor do ori_modules."""
from __future__ import annotations

import argparse

from . import common


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="ori-install-selective",
        description="Instalador SELETIVO do ORI SIEM — instala módulos escolhidos "
                    "(perfil, lista ou descritor de pacote), com dependências resolvidas.",
    )
    common.add_install_arguments(parser, with_selection=True)
    return parser


def main(argv=None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if not (args.profile or args.modules or args.package):
        parser.error("informe --profile, --modules ou --package")
    return common.run_cli(args, "selective")


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())