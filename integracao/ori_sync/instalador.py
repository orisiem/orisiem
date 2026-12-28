"""Instalador do ori_sync: cria banco, opcionalmente semeia dados sinteticos e exporta esquemas."""
import argparse
import pathlib

from .api import OriSync
from .armazenamento import Banco
from .contratos import esquemas_para_json


def instalar(caminho_db="ori_sync.db", semear_dados=True):
    banco = Banco(caminho_db)
    ori = OriSync(banco=banco)
    if semear_dados:
        from .exemplos import LOTE_A, LOTE_B, TENANT_A, TENANT_B, semear

        semear(ori, ori.emitir_contexto(TENANT_A, ator="instalador"), LOTE_A)
        semear(ori, ori.emitir_contexto(TENANT_B, ator="instalador"), LOTE_B)
    return ori


def exportar_esquemas(destino):
    destino = pathlib.Path(destino)
    destino.mkdir(parents=True, exist_ok=True)
    arquivo = destino / "contratos.v1.json"
    arquivo.write_text(esquemas_para_json(), encoding="utf-8")
    return arquivo


def main(argv=None):
    parser = argparse.ArgumentParser(description="Instalador do pacote ori_sync (ORI SIEM)")
    parser.add_argument("--db", default="ori_sync.db", help="caminho do banco SQLite")
    parser.add_argument("--sem-dados", action="store_true", help="nao semear dados sinteticos")
    parser.add_argument("--exportar-esquemas", default=None, help="diretorio de saida dos esquemas")
    args = parser.parse_args(argv)

    arquivo = exportar_esquemas(args.exportar_esquemas) if args.exportar_esquemas else None
    ori = instalar(args.db, semear_dados=not args.sem_dados)
    print(f"ori_sync instalado em {args.db}")
    if arquivo:
        print(f"esquemas exportados em {arquivo}")
    ctx = ori.emitir_contexto("tenant_acme", ator="instalador")
    saude = ori.painel_saude(ctx)
    print("painel de saude:", {chave: saude[chave] for chave in
                               ("tenant_id", "registros", "pendentes", "dead_letters", "quarentena")})
    ok, seq = ori.verificar_auditoria()
    print("cadeia de auditoria integra:", ok, seq)
    return ori


if __name__ == "__main__":
    main()