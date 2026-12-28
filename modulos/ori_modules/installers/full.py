"""(1) Instalador COMPLETO do ORI SIEM — instala todos os módulos do catálogo."""
from __future__ import annotations

import argparse

from . import common


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="ori-install-complete",
        description="Instalador COMPLETO do ORI SIEM — instala todos os módulos do catálogo, em ordem topológica.",
    )
    common.add_install_arguments(parser, with_selection=False)
    return parser


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)
    return common.run_cli(args, "full")


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())