#!/usr/bin/env python3
"""Gera SBOM CycloneDX 1.5 (JSON) do ORI SIEM, só com biblioteca padrão.

Determinístico (sem timestamp; serialNumber derivado por UUID5 do
conteúdo) para releases reproduzíveis. Componentes vêm de
``requirements.txt``; a versão instalada, quando disponível, entra como
propriedade. Em CI de release pode ser substituído/complementado por
Syft sobre a imagem, mantendo o mesmo nome de artefato.

Uso: python3 scripts/generate_sbom.py [--output sbom.cdx.json]
"""
from __future__ import annotations

import argparse
import ast
import hashlib
import json
import re
import uuid
from importlib import metadata
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

# Licenças SPDX conhecidas das dependências declaradas. Dependência nova
# sem entrada aqui sai como NOASSERTION e bloqueia release até revisão
# (docs/supply-chain-licencas.md) — nunca presuma licença permissiva.
KNOWN_LICENSES = {"pyyaml": "MIT"}


def core_version() -> str:
    tree = ast.parse((ROOT / "src/siem_soar/__init__.py").read_text(encoding="utf-8"))
    for node in tree.body:
        if isinstance(node, ast.Assign) and getattr(node.targets[0], "id", "") == "__version__":
            return ast.literal_eval(node.value)
    raise SystemExit("siem_soar.__version__ não encontrado")


def components() -> list[dict]:
    out = []
    for line in (ROOT / "requirements.txt").read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        name = re.split(r"[<>=!~ ]", line)[0]
        comp: dict = {
            "type": "library",
            "name": name,
            "bom-ref": f"pkg:pypi/{name.lower()}",
            "purl": f"pkg:pypi/{name.lower()}",
            "licenses": [{"license": {"id": KNOWN_LICENSES.get(name.lower(),
                                                              "NOASSERTION")}}],
            "properties": [{"name": "ori:requirement", "value": line}],
        }
        try:
            installed = metadata.version(name)
        except metadata.PackageNotFoundError:
            installed = ""
        if installed:
            comp["version"] = installed
            comp["purl"] = f"pkg:pypi/{name.lower()}@{installed}"
            comp["bom-ref"] = comp["purl"]
        out.append(comp)
    return sorted(out, key=lambda c: c["name"].lower())


def build_sbom() -> dict:
    version = core_version()
    comps = components()
    seed = json.dumps({"name": "ori-siem", "version": version, "components": comps},
                      sort_keys=True)
    req_hash = hashlib.sha256((ROOT / "requirements.txt").read_bytes()).hexdigest()
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "serialNumber": f"urn:uuid:{uuid.uuid5(uuid.NAMESPACE_URL, seed)}",
        "version": 1,
        "metadata": {
            "tools": [{"vendor": "ORI SIEM", "name": "scripts/generate_sbom.py",
                       "version": version}],
            "component": {
                "type": "application",
                "name": "ori-siem",
                "version": version,
                "bom-ref": f"pkg:pypi/ori-siem@{version}",
                "purl": f"pkg:pypi/ori-siem@{version}",
                "licenses": [{"license": {"id": "Apache-2.0"}}],
                "properties": [{"name": "ori:requirements-sha256", "value": req_hash}],
            },
        },
        "components": comps,
        "dependencies": [{
            "ref": f"pkg:pypi/ori-siem@{version}",
            "dependsOn": [c["bom-ref"] for c in comps],
        }],
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", default="sbom.cdx.json")
    args = parser.parse_args()
    sbom = build_sbom()
    Path(args.output).write_text(json.dumps(sbom, indent=2, ensure_ascii=False) + "\n",
                                 encoding="utf-8")
    print(f"SBOM CycloneDX {sbom['specVersion']}: {args.output} "
          f"(ori-siem {sbom['metadata']['component']['version']}, "
          f"{len(sbom['components'])} componente(s))")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
