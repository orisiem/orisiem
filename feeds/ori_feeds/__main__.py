# ori_feeds/__main__.py
"""Ponto de entrada: python -m ori_feeds <comando>."""
import sys

from .cli import main

if __name__ == "__main__":
    sys.exit(main())