"""Atalho executavel: python integracao/instalar.py --db ori_sync.db"""
import pathlib
import sys

RAIZ = pathlib.Path(__file__).resolve().parent
if str(RAIZ) not in sys.path:
    sys.path.insert(0, str(RAIZ))

from ori_sync.instalador import main  # noqa: E402

if __name__ == "__main__":
    main()