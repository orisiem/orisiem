"""ORI SIEM — linha de comando do pacote de análise (somente leitura sobre os dados)."""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

from .pipeline import run_analysis


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        prog="ori-siem",
        description="ORI SIEM — análise de risco, linha do tempo, hunting assistido e enriquecimento.",
    )
    sub = parser.add_subparsers(dest="command")
    demo = sub.add_parser("demo", help="Executa a análise completa sobre os dados sintéticos.")
    demo.add_argument("--data", default="data", help="Diretório dos dados sintéticos (padrão: data).")
    demo.add_argument("--out", default="out", help="Diretório de saída (padrão: out).")
    demo.add_argument("--now", default=None, help="Instante de referência ISO-8601 (padrão: 2026-12-27T12:00:00Z).")
    args = parser.parse_args(argv)

    if args.command != "demo":
        parser.print_help()
        return 1

    outcome = run_analysis(args.data, args.out, args.now)
    print(f"Entidades avaliadas: {len(outcome['assessments'])}")
    print(f"Agrupamentos na timeline: {len(outcome['timeline'].clusters)}")
    print(f"Veredito do hunting: {outcome['hunt'].verdict}")
    print(f"Saídas em: {Path(args.out).resolve()}")
    return 0


if __name__ == "__main__":
    sys.exit(main())