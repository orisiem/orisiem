# ori_scaling/cli.py
"""CLI do ORI CLOUD SCALING (python -m ori_scaling ...)."""
from __future__ import annotations

import argparse
import json
from dataclasses import replace
from typing import List, Optional

from .capacity import capacity_report
from .cost import CostModel
from .engine import AutoScaler
from .policy import MODES, default_policy
from .profiles import get_profile, profile_table
from .simulator import SCENARIOS, run_simulation


def cmd_profiles(args) -> int:
    rows = profile_table(CostModel())
    if args.json:
        print(json.dumps(rows, ensure_ascii=False, indent=2))
        return 0
    header = (f"{'slug':<11}{'perfil':<14}{'nós i/p/b':<11}{'hot/cold/frozen TB':<22}"
              f"{'EPS':>8}{'GB/dia':>9}{'USD/mês':>11}  gargalo")
    print(header)
    print("-" * len(header))
    for row in rows:
        nodes = f"{row['ingest']['count']}/{row['index']['count']}/{row['search']['count']}"
        stor = (f"{row['storage_tb']['hot_tb']}/{row['storage_tb']['cold_tb']}/"
                f"{row['storage_tb']['frozen_tb']}")
        print(f"{row['slug']:<11}{row['name']:<14}{nodes:<11}{stor:<22}"
              f"{row['capacity']['eps']:>8.0f}{row['capacity']['gb_per_day']:>9.1f}"
              f"{row['monthly_cost']:>11.2f}  {row['capacity']['bottleneck']}")
    return 0


def cmd_simulate(args) -> int:
    base = get_profile(args.perfil)
    policy = default_policy(base, mode=args.modo, dry_run=not args.aplicar)
    if args.teto is not None:
        policy = replace(policy, cost_cap_month=float(args.teto))
    result = run_simulation(scenario=args.cenario, profile=args.perfil, steps=args.passos,
                            step_minutes=args.passo_min, policy=policy, seed=args.seed)
    if args.json:
        print(json.dumps(result.to_dict(), ensure_ascii=False, indent=2))
        return 0
    print("ORI CLOUD SCALING — simulação")
    for line in result.summary_lines(only_actions=not args.tudo):
        print(line)
    return 0


def cmd_estado(args) -> int:
    base = get_profile(args.perfil)
    policy = default_policy(base, mode=args.modo, dry_run=True)
    scaler = AutoScaler(base, policy=policy)
    snapshot = scaler.snapshot()
    if args.json:
        print(json.dumps(snapshot, ensure_ascii=False, indent=2))
        return 0
    print(f"perfil={snapshot['profile']} ({snapshot['profile_name']}) modo={snapshot['mode']} "
          f"dry_run={snapshot['dry_run']}")
    print(f"capacidade={snapshot['capacity_eps']} EPS / "
          f"{snapshot['capacity_gb_per_day']} GB-dia (gargalo={snapshot['eps_bottleneck']})")
    print(f"custo={snapshot['monthly_cost']} {snapshot['currency']}/mês "
          f"teto={snapshot['cost_cap_month']} ({snapshot['cost_usage_pct']}%)")
    for name, layer in snapshot["layers"].items():
        print(f"  {name:<7} valor={layer['value']:<8} min={layer['min']:<8} "
              f"max={layer['max']:<8} passo={layer['step']}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="ori_scaling",
        description="ORI CLOUD SCALING — dimensionamento manual e automático da infraestrutura")
    sub = parser.add_subparsers(dest="comando", required=True)

    p = sub.add_parser("profiles", help="lista os perfis manuais com capacidade e custo")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_profiles)

    s = sub.add_parser("simulate", help="executa o simulador (DRY-RUN por padrão)")
    s.add_argument("--cenario", default="pico", choices=list(SCENARIOS))
    s.add_argument("--perfil", default="medio")
    s.add_argument("--passos", type=int, default=60)
    s.add_argument("--passo-min", dest="passo_min", type=int, default=5)
    s.add_argument("--modo", default="auto", choices=list(MODES))
    s.add_argument("--aplicar", action="store_true",
                   help="desliga o DRY-RUN e aplica as ações permitidas")
    s.add_argument("--teto", type=float, default=None,
                   help="sobrescreve o teto de custo mensal")
    s.add_argument("--seed", type=int, default=7)
    s.add_argument("--json", action="store_true")
    s.add_argument("--tudo", action="store_true", help="mostra também as linhas sem ação")
    s.set_defaults(func=cmd_simulate)

    e = sub.add_parser("estado", help="snapshot do dimensionamento de um perfil")
    e.add_argument("--perfil", default="medio")
    e.add_argument("--modo", default="auto", choices=list(MODES))
    e.add_argument("--json", action="store_true")
    e.set_defaults(func=cmd_estado)
    return parser


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())