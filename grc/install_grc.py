#!/usr/bin/env python3
"""Instalador e verificador do módulo GRC do ORI SIEM.

Uso:
  python3 install_grc.py --db ./dados/ori_grc.db --seed
  python3 install_grc.py --catalogs
  python3 install_grc.py --db ./dados/ori_grc.db --check
"""
import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from grc import audit_trail, db, frameworks, seed as seed_mod  # noqa: E402


def main():
    parser = argparse.ArgumentParser(description="Instalador do módulo GRC do ORI SIEM")
    parser.add_argument("--db", default="./dados/ori_grc.db", help="caminho do banco SQLite")
    parser.add_argument("--seed", action="store_true", help="carrega tenant sintético de demonstração")
    parser.add_argument("--catalogs", action="store_true", help="lista o catálogo de frameworks")
    parser.add_argument("--check", action="store_true", help="valida esquema, catálogos e cadeia de hash")
    args = parser.parse_args()

    conn = db.connect(args.db)
    db.init_db(conn)

    if args.catalogs:
        frameworks.register_catalogs(conn)
        total = 0
        for row in frameworks.catalog_summary(conn):
            print("{:<16} {:>4} controles  {}".format(row["code"], row["controles"], row["name"]))
            total += row["controles"]
        print("\nTotal de controles de catálogo: {}".format(total))
        return 0

    frameworks.register_catalogs(conn)
    print("Catálogos registrados. Banco: {}".format(args.db))

    if args.seed:
        info = seed_mod.seed(conn)
        print("Tenant sintético: {}".format(info.get("tenant")))
        print("Cadeia de auditoria íntegra: {}".format(info.get("chain", {}).get("ok")))

    if args.check:
        ok = True
        for row in conn.execute("SELECT id FROM tenants").fetchall():
            res = audit_trail.verify_chain(conn, row["id"])
            print("Tenant {}: cadeia={} entradas={}".format(row["id"], res["ok"], res["entries"]))
            ok = ok and res["ok"]
        resumo = frameworks.catalog_summary(conn)
        print("Frameworks disponíveis: {}".format(len(resumo)))
        print("Verificação concluída: {}".format("OK" if ok else "FALHA"))
        return 0 if ok else 1

    return 0


if __name__ == "__main__":
    raise SystemExit(main())