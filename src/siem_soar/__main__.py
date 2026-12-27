"""CLI: PYTHONPATH=src python3 -m siem_soar --regras regras --playbooks playbooks --eventos exemplos/eventos.jsonl"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .connectors import JsonlConnector, SyslogConnector
from .ingest import SUPPORTED_FORMATS, UniversalConnector
from .cti import IndicatorStore
from .engine import Engine


def main(argv: list[str] | None = None) -> int:
    """CLI do núcleo: lê eventos, processa no Engine e imprime o resumo JSON; retorna 0."""
    parser = argparse.ArgumentParser(prog="siem_soar", description="SIEM+SOAR OSS (núcleo)")
    parser.add_argument("--regras", default="regras")
    parser.add_argument("--playbooks", default="playbooks")
    parser.add_argument("--eventos", required=True, help="arquivo de logs em qualquer formato (detecção automática)")
    parser.add_argument("--formato", choices=["auto", "jsonl", "syslog"], default="auto",
                        help="auto aceita todos os formatos, inclusive misturados")
    parser.add_argument("--timezone", default="UTC",
                        help="fuso assumido p/ timestamps sem fuso (ex.: America/Sao_Paulo)")
    parser.add_argument("--mostrar-eventos", action="store_true",
                        help="inclui eventos normalizados na saída")
    parser.add_argument("--executar", action="store_true",
                        help="desliga dry-run (ações reais; padrão é simular)")
    parser.add_argument("--aprovar", default="",
                        help="aprovações de uso único, separadas por vírgula: "
                             "passo, playbook/passo ou playbook/passo/alerta")
    parser.add_argument("--aprovador", default="",
                        help="quem aprova (obrigatório com --aprovar; vai p/ auditoria)")
    parser.add_argument("--saida", default="saida-soar")
    parser.add_argument("--tenant", default="",
                        help="tenant/cliente dono dos eventos (isolamento)")
    parser.add_argument("--ambiente", default="prod",
                        help="ambiente do tenant (ex.: prod, homolog, ot)")
    parser.add_argument("--iocs", action="append", default=[],
                        help="arquivo local de IOCs (.json/.jsonl/.csv, STIX-like); "
                             "repita p/ vários feeds. Sem rede.")
    parser.add_argument("--cti-min-confianca", type=float, default=50.0,
                        help="confiança efetiva mínima p/ match de IOC (0-100)")
    args = parser.parse_args(argv)
    if args.aprovar.strip() and not args.aprovador.strip():
        parser.error("--aprovar exige --aprovador identificado (auditoria)")
    if args.executar:
        print("AVISO: --executar desliga o dry-run; ações destrutivas "
              "continuam exigindo aprovação de uso único.", file=sys.stderr)

    cti_store = None
    cti_ingest = []
    if args.iocs:
        cti_store = IndicatorStore(min_confidence=args.cti_min_confianca)
        for ioc_path in args.iocs:
            cti_ingest.append({"arquivo": ioc_path,
                               **cti_store.load_file(ioc_path).to_dict()})
    engine = Engine.from_paths(args.regras, args.playbooks,
                               dry_run=not args.executar, base_dir=args.saida,
                               cti_store=cti_store,
                               tenant_id=args.tenant,
                               environment=args.ambiente)
    if args.formato == "syslog":
        connector = SyslogConnector()
    elif args.formato == "jsonl":
        connector = JsonlConnector()
    else:
        connector = UniversalConnector(default_timezone=args.timezone)
    approved = [s.strip() for s in args.aprovar.split(",") if s.strip()]

    summary = {"alertas": [], "execucoes": [], "cti_matches": [],
               "cti_ingest": cti_ingest, "eventos_normalizados": []}
    for event in connector.read(args.eventos):
        if args.mostrar_eventos:
            summary["eventos_normalizados"].append(event.to_dict())
        result = engine.process(event, approved_steps=approved,
                                approved_by=args.aprovador.strip())
        summary["alertas"].extend(result["alerts"])
        summary["execucoes"].extend(result["executions"])
        summary["cti_matches"].extend(result["cti_matches"])
    if isinstance(connector, UniversalConnector) and connector.last_batch:
        summary["ingestao"] = connector.last_batch.stats
        summary["quarentena"] = [q.to_dict()
                                 for q in connector.last_batch.quarantined]
        summary["formatos_suportados"] = list(SUPPORTED_FORMATS)
    summary["stats"] = engine.stats
    summary["dry_run"] = engine.dry_run
    summary["tenant_id"] = engine.tenant_id or None
    summary["environment"] = engine.environment or None
    json.dump(summary, sys.stdout, ensure_ascii=False, indent=2, default=str)
    print()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
