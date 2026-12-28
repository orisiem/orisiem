#!/usr/bin/env bash
# Instalador do ori_ruleops (somente biblioteca padrao do Python + SQLite).
set -euo pipefail

ROOT="$(cd "$(dirname "$0")" && pwd)"
DB="${1:-$ROOT/ruleops.sqlite3}"

if ! command -v python3 >/dev/null 2>&1; then
  echo "python3 nao encontrado"
  exit 1
fi

cd "$ROOT"

echo "[1/3] Verificando versao do Python"
python3 - <<'PY'
import sys
assert sys.version_info >= (3, 8), "Python 3.8+ obrigatorio"
print("python", sys.version.split()[0])
PY

echo "[2/3] Inicializando banco e carregando demonstracao em $DB"
python3 -m ruleops.cli --db "$DB" install >/dev/null
python3 -m ruleops.cli --db "$DB" coverage

echo "[3/3] Executando a suite de testes"
python3 -m unittest discover -s tests -t . -v

echo "Instalacao concluida. Banco: $DB"