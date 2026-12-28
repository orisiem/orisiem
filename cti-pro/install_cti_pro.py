#!/usr/bin/env python3
"""Instalador do módulo CTI do ORI SIEM: esquema, catálogo sintético e verificação."""
from __future__ import annotations

import argparse
import json
import os
import sys

RAIZ = os.path.dirname(os.path.abspath(__file__))
if RAIZ not in sys.path:
    sys.path.insert(0, RAIZ)

from ori_cti_pro.core import Sessao  # noqa: E402
from ori_cti_pro.db import Banco  # noqa: E402
from ori_cti_pro.seed import semear_catalogo  # noqa: E402

EXEMPLOS = os.path.join(RAIZ, "examples", "catalogo_sintetico.json")


def instalar(db_caminho: str, tenant: str, usuario: str, exemplos: str, sem_seed: bool) -> dict:
    banco = Banco(db_caminho)
    banco.aplicar_schema()
    sessao = Sessao(banco, tenant, usuario, "admin_tenant")
    resumo = {"banco": db_caminho, "tenant": tenant, "semeadura": {}}
    if not sem_seed and os.path.exists(exemplos):
        with open(exemplos, "r", encoding="utf-8") as fh:
            catalogo = json.load(fh)
        resumo["semeadura"] = semear_catalogo(sessao, catalogo)
    resumo["auditoria"] = sessao.verificar_cadeia()
    banco.fechar()
    return resumo


def main(argv=None) -> int:
    p = argparse.ArgumentParser(description="Instalador do módulo CTI — ORI SIEM")
    p.add_argument("--db", default="ori_cti.db")
    p.add_argument("--tenant", default="tenant-demo")
    p.add_argument("--usuario", default="instalador.ori")
    p.add_argument("--exemplos", default=EXEMPLOS)
    p.add_argument("--sem-seed", action="store_true")
    args = p.parse_args(argv)
    resumo = instalar(args.db, args.tenant, args.usuario, args.exemplos, args.sem_seed)
    print(json.dumps(resumo, ensure_ascii=False, indent=2))
    return 0 if resumo["auditoria"]["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())