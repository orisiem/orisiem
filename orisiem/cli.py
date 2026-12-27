"""CLI do ORI SIEM: demo, validacao de regras e ingestao de arquivo."""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .detect.engine import Engine
from .detect.rule import load_rules
from .pipeline import Pipeline
from .store import Store

_SAMPLES = [
    '{"@timestamp":"2026-12-26T12:00:00Z","event":{"action":"logon","outcome":"failure"},'
    '"user":{"name":"joao"},"source":{"ip":"203.0.113.5"},"asset":{"criticality":90}}',
    "2026-12-26T12:00:05Z ws01 sshd[123]: Failed password for root from 198.51.100.7 port 22 ssh2",
    "CEF:0|Acme|FW|1.0|100|Acesso negado|5|src=203.0.113.9 dst=10.0.0.5 dpt=22 suser=ana",
]


def _demo(rules_dir: str) -> int:
    """Roda o pipeline com eventos sinteticos e imprime o resumo."""
    rules = load_rules([rules_dir])
    pipeline = Pipeline(Engine(rules), Store())
    summary = pipeline.ingest("demo", _SAMPLES)
    print(json.dumps({
        "received": summary["received"],
        "parsed": summary["parsed"],
        "quarantined": len(summary["quarantined"]),
        "alerts": len(summary["alerts"]),
        "cases": len(summary["cases"]),
    }, indent=2, ensure_ascii=False))
    return 0


def _validate_rules(path: str) -> int:
    """Valida as regras YAML do caminho informado."""
    rules = load_rules([path])
    print(f"{len(rules)} regra(s) valida(s) em {path}")
    return 0


def _ingest(file: str, tenant: str, rules_dir: str) -> int:
    """Ingere um arquivo JSONL/syslog e imprime o resumo."""
    rules = load_rules([rules_dir])
    pipeline = Pipeline(Engine(rules), Store())
    lines = Path(file).read_text(encoding="utf-8").splitlines()
    summary = pipeline.ingest(tenant, lines)
    print(json.dumps({k: summary[k] for k in ("received", "parsed", "quarantined")},
                     indent=2, ensure_ascii=False))
    print(f"alertas: {len(summary['alerts'])}  casos: {len(summary['cases'])}")
    return 0


def main(argv: list[str] | None = None) -> int:
    """Ponto de entrada da CLI."""
    parser = argparse.ArgumentParser(prog="orisiem", description="ORI SIEM - nucleo SIEM/SOAR")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_demo = sub.add_parser("demo", help="roda o pipeline com eventos sinteticos")
    p_demo.add_argument("--rules", default="rules")

    p_rules = sub.add_parser("rules", help="valida regras YAML")
    p_rules.add_argument("path", nargs="?", default="rules")

    p_ing = sub.add_parser("ingest", help="ingere um arquivo JSONL/syslog")
    p_ing.add_argument("file")
    p_ing.add_argument("--tenant", default="demo")
    p_ing.add_argument("--rules", default="rules")

    args = parser.parse_args(argv)
    if args.cmd == "demo":
        return _demo(args.rules)
    if args.cmd == "rules":
        return _validate_rules(args.path)
    return _ingest(args.file, args.tenant, args.rules)


if __name__ == "__main__":
    sys.exit(main())
