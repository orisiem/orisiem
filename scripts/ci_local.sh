#!/usr/bin/env bash
# Espelho local do GitHub Actions + GitLab CI (sem publicar nada).
# Uso: ./scripts/ci_local.sh           # tudo que o ambiente permitir
#      SKIP_TESTS=1 ./scripts/ci_local.sh
# Docker/pip-audit são executados se presentes; ausência vira aviso,
# nunca sucesso silencioso (o CI remoto continua bloqueante).
set -euo pipefail
cd "$(dirname "$0")/.."
PY="${PYTHON:-python3}"
step() { printf '\n==> %s\n' "$*"; }

step "Gates (versão/deps/Docker/compose/segredos/Dependabot)"
"$PY" scripts/check_gates.py

step "Compilar código-fonte"
"$PY" -m compileall -q src backend tests scripts

if [[ "${SKIP_TESTS:-0}" != "1" ]]; then
  step "Testes (unittest)"
  "$PY" -m unittest discover -s tests
fi

step "Dashboard (sintaxe JS + sem CDN)"
if command -v node >/dev/null 2>&1; then
  node --check frontend/dashboard/app.js
else
  echo "AVISO: node ausente; sintaxe JS não verificada localmente."
fi
if grep -RInE 'https?://|//cdn|url\(http' \
    frontend/dashboard/index.html frontend/dashboard/styles.css \
    frontend/dashboard/app.js; then
  echo "Recurso externo encontrado no dashboard." >&2
  exit 1
fi
echo "Dashboard sem recursos externos."

step "Instalador Ubuntu (sintaxe + dry-run lab/produção)"
bash -n install.sh
./install.sh install --dry-run --mode lab --yes >/dev/null
./install.sh install --dry-run --mode production --runtime docker --yes >/dev/null
echo "Instalador dry-run OK."

step "SBOM CycloneDX + checksums (artefatos temporários)"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
"$PY" scripts/generate_sbom.py --output "$tmp/sbom.cdx.json"
"$PY" -m json.tool "$tmp/sbom.cdx.json" >/dev/null
"$PY" scripts/make_checksums.py "$tmp/sbom.cdx.json" --output "$tmp/SHA256SUMS"
(cd "$tmp" && sha256sum -c SHA256SUMS)

step "pip-audit (se instalado)"
if "$PY" -m pip_audit --version >/dev/null 2>&1; then
  "$PY" -m pip_audit -r requirements.txt
else
  echo "AVISO: pip-audit ausente (pip install -r requirements-dev.txt);"
  echo "       auditoria roda bloqueante no CI remoto."
fi

step "Docker (build + smoke endurecido, se presente; sem push)"
if command -v docker >/dev/null 2>&1; then
  docker build -t ori-siem:ci-local .
  docker run --rm --network none --read-only --cap-drop ALL \
    --security-opt no-new-privileges:true ori-siem:ci-local --help >/dev/null
  docker compose config --quiet
  echo "Docker build/smoke/compose OK."
else
  echo "AVISO: docker ausente neste ambiente; build/smoke rodam no CI."
fi

printf '\nCI LOCAL OK\n'
