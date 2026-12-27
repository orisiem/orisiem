#!/usr/bin/env python3
"""Gera SHA256SUMS determinístico (ordenado) para artefatos de release.

Uso: python3 scripts/make_checksums.py dist/* sbom.cdx.json --output SHA256SUMS
Verificação: sha256sum -c SHA256SUMS
"""
from __future__ import annotations

import argparse
import hashlib
from pathlib import Path


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("files", nargs="+", help="arquivos (ou diretórios) a somar")
    parser.add_argument("--output", default="SHA256SUMS")
    args = parser.parse_args()

    paths: list[Path] = []
    for item in args.files:
        p = Path(item)
        paths.extend(sorted(p.rglob("*")) if p.is_dir() else [p])
    paths = [p for p in paths if p.is_file() and p.name != Path(args.output).name]
    if not paths:
        raise SystemExit("nenhum arquivo para somar")

    # Caminhos relativos ao diretório do SHA256SUMS: `sha256sum -c`
    # funciona dentro da pasta dos artefatos baixados da release.
    out_dir = Path(args.output).resolve().parent
    def rel(p: Path) -> str:
        try:
            return p.resolve().relative_to(out_dir).as_posix()
        except ValueError:
            return p.as_posix()
    lines = [f"{sha256(p)}  {rel(p)}" for p in sorted(paths, key=rel)]
    Path(args.output).write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(f"{args.output}: {len(lines)} arquivo(s)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
