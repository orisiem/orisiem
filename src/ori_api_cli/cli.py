"""CLI original do ORI SIEM: importar IOC, enriquecer alerta, score, feeds.

Uso (a partir da raiz do projeto)::

    PYTHONPATH=src python3 -m ori_api_cli importar-ioc exemplos/iocs.json exemplos/iocs.csv
    PYTHONPATH=src python3 -m ori_api_cli enriquecer-alerta alerta.json --ioc exemplos/iocs.json
    PYTHONPATH=src python3 -m ori_api_cli calcular-score alerta.json --ioc exemplos/iocs.csv
    PYTHONPATH=src python3 -m ori_api_cli listar-feeds --ioc exemplos/iocs.json --formato texto

Saída JSON por padrão (``--formato texto`` p/ leitura humana),
``-`` lê de stdin, ``--saida ARQUIVO`` grava em vez de imprimir e
``--agora ISO`` fixa o relógio (testes/reprodutibilidade). Offline:
nenhum subcomando busca rede; URL como arquivo é recusada.
Códigos de saída: 0 ok, 2 erro de entrada/uso, 3 registro rejeitado
com ``--estrito``. Somente biblioteca padrão.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import tempfile
from pathlib import Path
from typing import Any, TextIO

from .api import VERSAO_API, ApiError, OriApi, parse_momento

__all__ = ["construir_parser", "main"]


def construir_parser() -> argparse.ArgumentParser:
    """Monta o parser argparse com os quatro subcomandos da CLI."""
    comum = argparse.ArgumentParser(add_help=False)
    comum.add_argument("--min-confianca", type=float, default=50.0,
                       metavar="N",
                       help="confiança efetiva mínima p/ match (0–100, "
                            "padrão 50)")
    comum.add_argument("--agora", default=None, metavar="ISO",
                       help="relógio fixo ISO-8601 (ex.: "
                            "2026-12-25T21:00:00Z)")
    comum.add_argument("--formato", choices=("json", "texto"),
                       default="json", help="formato de saída")
    comum.add_argument("--saida", default=None, metavar="ARQUIVO",
                       help="grava a saída neste arquivo (JSON/texto)")
    comum.add_argument("--tenant", default=None, metavar="TENANT",
                       help="cliente/tenant dono dos dados (isolamento "
                            "cross-tenant: alerta/IOC de outro é recusado)")
    comum.add_argument("--ambiente", default="prod", metavar="AMBIENTE",
                       help="ambiente do tenant (padrão prod)")

    com_ioc = argparse.ArgumentParser(add_help=False)
    com_ioc.add_argument("--ioc", action="append", default=[],
                         metavar="ARQUIVO",
                         help="arquivo local de IOCs .json/.jsonl/.csv; "
                              "repita p/ vários feeds")

    parser = argparse.ArgumentParser(
        prog="ori-api-cli",
        description="ORI SIEM — API/CLI offline de IOC, enriquecimento "
                    "de alerta, score e feeds")
    parser.add_argument("--versao", action="version",
                        version=f"ori-api-cli {VERSAO_API}")
    sub = parser.add_subparsers(dest="comando", required=True)

    p_importar = sub.add_parser(
        "importar-ioc", aliases=("importar", "import"),
        parents=[comum], help="importa IOCs JSON/JSONL/CSV e resume")
    p_importar.add_argument("arquivos", nargs="+", metavar="ARQUIVO",
                            help="arquivos de IOC ('-' = stdin)")
    p_importar.add_argument("--fonte-padrao", default=None,
                            help="fonte p/ registros sem source/feed")
    p_importar.add_argument("--formato-entrada",
                            choices=("auto", "json", "jsonl", "csv"),
                            default="auto",
                            help="força o formato de entrada")
    p_importar.add_argument("--estrito", action="store_true",
                            help="sai com código 3 se algo for rejeitado")
    p_importar.add_argument("--detalhar", action="store_true",
                            help="inclui os indicadores normalizados")

    p_enriquecer = sub.add_parser(
        "enriquecer-alerta", aliases=("enriquecer", "enrich"),
        parents=[comum, com_ioc],
        help="enriquece um alerta JSON com matches de IOC e score")
    p_enriquecer.add_argument("alerta", metavar="ALERTA.json",
                              help="arquivo do alerta ('-' = stdin)")

    p_score = sub.add_parser(
        "calcular-score", aliases=("score",), parents=[comum, com_ioc],
        help="calcula o score explicável 0–100 de um alerta JSON")
    p_score.add_argument("alerta", metavar="ALERTA.json",
                         help="arquivo do alerta ('-' = stdin)")

    sub.add_parser("listar-feeds", aliases=("feeds",),
                   parents=[comum, com_ioc],
                   help="lista os feeds/fontes dos IOCs carregados")
    return parser


# ------------------------------------------------------------------- entrada
def _ler_alerta(caminho: str, stdin: TextIO) -> dict[str, Any]:
    """Lê o alerta JSON de arquivo ou stdin; exige objeto JSON."""
    if caminho == "-":
        texto = stdin.read()
    else:
        try:
            texto = Path(caminho).read_text(encoding="utf-8-sig")
        except (OSError, UnicodeDecodeError) as exc:
            raise ApiError(f"alerta não lido ({caminho}): {exc}") from exc
    texto = texto.lstrip("\ufeff")   # BOM também via stdin
    try:
        dados = json.loads(texto)
    except json.JSONDecodeError as exc:
        raise ApiError(f"alerta não é JSON válido: {exc}") from exc
    if not isinstance(dados, dict):
        raise ApiError("alerta deve ser um objeto JSON "
                       f"(veio {type(dados).__name__})")
    return dados


def _api_com_iocs(args: argparse.Namespace, agora: Any,
                  stdin: TextIO) -> tuple[OriApi, dict[str, Any] | None]:
    """API já com os ``--ioc`` importados (+ resumo, p/ não esconder
    registro rejeitado de quem só pediu enriquecer/score/feeds)."""
    api = OriApi(min_confianca=args.min_confianca, tenant_id=args.tenant,
                 environment=args.ambiente)
    if not args.ioc:
        return api, None
    resumo = _importar(api, args.ioc, agora=agora, stdin=stdin)
    return api, resumo


def _importar(api: OriApi, arquivos: list[str], *, agora: Any,
              stdin: TextIO, fonte_padrao: str | None = None,
              formato_entrada: str = "auto") -> dict[str, Any]:
    """Importa misturando arquivos e stdin (``-``) num resumo só."""
    entradas: list[dict[str, Any]] = []
    locais = [a for a in arquivos if a != "-"]
    if locais:
        resumo = api.importar_arquivos(
            locais, fonte_padrao=fonte_padrao,
            formato_entrada=formato_entrada, agora=agora)
        entradas.extend(resumo["arquivos"])
    if "-" in arquivos:
        resumo = api.importar_texto(
            stdin.read(), formato=formato_entrada,
            fonte=fonte_padrao or "stdin", nome="stdin", agora=agora)
        entradas.extend(resumo["arquivos"])
    # Reagrega sobre o estado final (indicadores/fontes já incluem tudo).
    return api.resumo_importacao(entradas)


def _aviso_rejeitados(resumo: dict[str, Any] | None) -> str | None:
    """Aviso de registros rejeitados na importação, ou None."""
    if resumo and resumo["rejeitados"]:
        return (f"{resumo['rejeitados']} registro(s) de IOC "
                f"rejeitado(s) na importação")
    return None


# --------------------------------------------------------------------- saída
def _gravar_saida(caminho: str, conteudo: str) -> int:
    """Grava a saída de forma atômica e devolve o nº de bytes."""
    destino = Path(caminho)
    destino.parent.mkdir(parents=True, exist_ok=True)
    fd, temporario = tempfile.mkstemp(dir=str(destino.parent),
                                      prefix=destino.name + ".",
                                      suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(conteudo)
        os.replace(temporario, destino)     # troca atômica, sem meio-arquivo
    except BaseException:
        try:
            os.unlink(temporario)
        except OSError:
            pass
        raise
    return len(conteudo.encode("utf-8"))


def _emitir(resultado: dict[str, Any], texto: str, args: argparse.Namespace,
            stdout: TextIO) -> None:
    """Imprime JSON/texto ou grava em --saida confirmando os bytes."""
    conteudo = texto if args.formato == "texto" else json.dumps(
        resultado, ensure_ascii=False, indent=2) + "\n"
    if not args.saida:
        stdout.write(conteudo)
        return
    bytes_gravados = _gravar_saida(args.saida, conteudo)
    if args.formato == "texto":
        stdout.write(f"saída gravada em {args.saida} "
                     f"({bytes_gravados} bytes)\n")
    else:
        stdout.write(json.dumps({"saida": args.saida,
                                 "bytes": bytes_gravados},
                                ensure_ascii=False) + "\n")


def _texto_importacao(r: dict[str, Any]) -> str:
    """Resumo legível da importação de IOCs."""
    linhas = [f"IOCs: {r['aceitos']} aceito(s), {r['fundidos']} "
              f"fundido(s), {r['rejeitados']} rejeitado(s) de "
              f"{r['total_registros']} registro(s); "
              f"{r['total_indicadores']} indicador(es) distinto(s)"]
    for arquivo in r["arquivos"]:
        linhas.append(f"- {arquivo['arquivo']} ({arquivo['formato']}): "
                      f"{arquivo['accepted']} aceito(s), "
                      f"{arquivo['merged']} fundido(s), "
                      f"{arquivo['rejected']} rejeitado(s)")
        for erro in arquivo["errors"]:
            linhas.append(f"    rejeitado [{erro['where']}]: {erro['error']}")
    if r["fontes"]:
        linhas.append("fontes: " + ", ".join(r["fontes"]))
    return "\n".join(linhas) + "\n"


def _texto_score(score: dict[str, Any]) -> str:
    """Score legível, com componentes e explicação."""
    comp = score["componentes"]
    linhas = [f"score {score['score']:g}/100 ({score['faixa']}) — "
              f"severidade {comp['severidade_base']:g} + IOC "
              f"{comp['ioc']:g} + corroboração {comp['corroboracao']:g} "
              f"+ contexto {comp['contexto']:g}"]
    linhas.extend(f"  {nota}" for nota in score["explicacao"])
    return "\n".join(linhas) + "\n"


def _texto_enriquecido(alerta: dict[str, Any]) -> str:
    """Alerta enriquecido legível: matches, avisos e score."""
    ori = alerta["ori"]
    linhas = [f"alerta {alerta.get('id', '?')} "
              f"({alerta.get('severity', alerta.get('severidade', '?'))}): "
              f"{ori['total_matches']} match(es) de IOC, severidade "
              f"sugerida {ori['severidade_sugerida']}"]
    for match in ori["matches"]:
        linhas.append(f"- {match['type']} {match['value']} "
                      f"[{match['match_kind']} em {match['field']}] "
                      f"confiança efetiva {match['effective_confidence']:g} "
                      f"de {', '.join(match['sources'])}")
    linhas.extend(f"aviso: {aviso}" for aviso in ori["avisos"])
    return "\n".join(linhas) + "\n" + _texto_score(ori["score"])


def _texto_feeds(r: dict[str, Any]) -> str:
    """Lista legível dos feeds agregados."""
    linhas = [f"{r['total_feeds']} feed(s), {r['total_indicadores']} "
              f"indicador(es) distinto(s), {r['indicadores_ativos']} "
              f"ativo(s)"]
    for feed in r["feeds"]:
        tipos = ", ".join(f"{tipo}={n}" for tipo, n in feed["tipos"].items())
        linhas.append(f"- {feed['feed']}: {feed['indicadores']} "
                      f"indicador(es) ({feed['ativos']} ativo(s)), "
                      f"confiança média {feed['confianca_media']:g}, "
                      f"tipos {tipos}")
    return "\n".join(linhas) + "\n"


# ---------------------------------------------------------------------- main
def main(argv: list[str] | None = None, *,
         stdout: TextIO | None = None, stderr: TextIO | None = None,
         stdin: TextIO | None = None) -> int:
    """Ponto de entrada da CLI; devolve o código de saída (0/2/3)."""
    stdout = stdout if stdout is not None else sys.stdout
    stderr = stderr if stderr is not None else sys.stderr
    stdin = stdin if stdin is not None else sys.stdin
    args = construir_parser().parse_args(argv)
    try:
        agora = parse_momento(args.agora) if args.agora else None

        if args.comando in ("importar-ioc", "importar", "import"):
            api = OriApi(min_confianca=args.min_confianca,
                         tenant_id=args.tenant, environment=args.ambiente)
            resultado = _importar(
                api, args.arquivos, agora=agora, stdin=stdin,
                fonte_padrao=args.fonte_padrao,
                formato_entrada=args.formato_entrada)
            if not args.detalhar:
                resultado = {k: v for k, v in resultado.items()
                             if k != "indicadores"}
            _emitir(resultado, _texto_importacao(resultado), args, stdout)
            return 3 if args.estrito and resultado["rejeitados"] else 0

        if args.comando in ("listar-feeds", "feeds"):
            if not args.ioc:
                raise ApiError("listar-feeds exige ao menos um --ioc")
            api, resumo = _api_com_iocs(args, agora, stdin)
            resultado = api.listar_feeds(agora=agora)
            aviso = _aviso_rejeitados(resumo)
            if aviso:
                resultado["avisos"] = [aviso]
            _emitir(resultado, _texto_feeds(resultado), args, stdout)
            return 0

        # enriquecer-alerta / calcular-score
        alerta = _ler_alerta(args.alerta, stdin)
        api, resumo = _api_com_iocs(args, agora, stdin)
        aviso = _aviso_rejeitados(resumo)
        if args.comando in ("enriquecer-alerta", "enriquecer", "enrich"):
            resultado = api.enriquecer_alerta(alerta, agora=agora)
            if aviso:
                resultado["ori"]["avisos"].append(aviso)
            _emitir(resultado, _texto_enriquecido(resultado), args, stdout)
        else:
            resultado = {"alerta_id": alerta.get("id"),
                         **api.calcular_score(alerta)}
            if aviso:
                resultado["avisos"] = [aviso]
            _emitir(resultado, _texto_score(resultado), args, stdout)
        return 0
    except ApiError as exc:
        stderr.write(f"erro: {exc}\n")
        return 2
    except OSError as exc:
        stderr.write(f"erro: {exc}\n")
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
