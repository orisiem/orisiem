"""Interface de linha de comando do módulo CTI (ORI SIEM)."""
from __future__ import annotations

import argparse
import json

from .collect import Coletor
from .core import Sessao
from .correlate import CorrelacaoServico
from .db import Banco
from .indicators import IndicadorServico
from .reports import relatorio_executivo, relatorio_tecnico, render_html
from .screens import montar_tela_cti
from .sharing import CompartilhamentoServico


def construir_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="ori_cti_pro", description="Módulo CTI do ORI SIEM")
    p.add_argument("--db", default="ori_cti.db")
    p.add_argument("--tenant", default="tenant-demo")
    p.add_argument("--usuario", default="operador.ori")
    p.add_argument("--papel", default="admin_tenant")
    sub = p.add_subparsers(dest="comando", required=True)
    sub.add_parser("coletar")
    sub.add_parser("expirar")
    sub.add_parser("correlacionar")
    rep = sub.add_parser("relatorio")
    rep.add_argument("--formato", choices=["json", "html"], default="json")
    rep.add_argument("--tipo", choices=["executivo", "tecnico"], default="tecnico")
    exp = sub.add_parser("exportar")
    exp.add_argument("--nome", default="pacote")
    exp.add_argument("--tlp", default="AMBER")
    imp = sub.add_parser("importar")
    imp.add_argument("--arquivo", required=True)
    imp.add_argument("--source-id", type=int, required=True)
    sub.add_parser("auditar")
    sub.add_parser("tela")
    return p


def main(argv=None) -> int:
    args = construir_parser().parse_args(argv)
    banco = Banco(args.db)
    banco.aplicar_schema()
    sessao = Sessao(banco, args.tenant, args.usuario, args.papel)

    if args.comando == "coletar":
        saida = Coletor(sessao).executar_vencidas()
    elif args.comando == "expirar":
        saida = {"expirados": IndicadorServico(sessao).sweep_expiracao()}
    elif args.comando == "correlacionar":
        saida = {"alertas": CorrelacaoServico(sessao).varrer()}
    elif args.comando == "relatorio":
        rel = relatorio_executivo(sessao) if args.tipo == "executivo" else relatorio_tecnico(sessao)
        saida = render_html(rel) if args.formato == "html" else rel
        print(saida if isinstance(saida, str) else json.dumps(saida, ensure_ascii=False, indent=2))
        return 0
    elif args.comando == "exportar":
        saida = CompartilhamentoServico(sessao).exportar(args.nome, args.tlp)["bundle"]
    elif args.comando == "importar":
        with open(args.arquivo, "r", encoding="utf-8") as fh:
            bundle = json.load(fh)
        saida = CompartilhamentoServico(sessao).importar(bundle, args.source_id)
    elif args.comando == "auditar":
        saida = sessao.verificar_cadeia()
    elif args.comando == "tela":
        saida = montar_tela_cti(sessao)
    else:
        return 2
    print(json.dumps(saida, ensure_ascii=False, indent=2, default=str))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())