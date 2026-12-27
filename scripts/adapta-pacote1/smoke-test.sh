#!/usr/bin/env bash
# ORI SIEM — smoke test honesto do pacote 0.4.0 (MVP CLI/local)
#
# O que é verificado (sem inventar endpoint, usuário ou senha):
#   1. Python 3.11+
#   2. import do pacote siem_soar (layout src, PYTHONPATH=src)
#   3. backend/mvp.py --demo (inclui tentativa de confirmar alerta pela saída)
#   4. ingestão sintética com exemplos/eventos.jsonl
#   5. tenant sintético "tenant-homologacao" (campo no evento; flag --tenant só se existir)
#   6. login: comportamento real do CLI (opera sem credenciais; API HTTP não documentada)
#   7. sintaxe do dashboard (node --check frontend/dashboard/app.js)
#   8. health HTTP opcional (--base-url / ORISIEM_BASE_URL); ausência = SKIP, nunca falha
#
# Saída: PASS / FAIL / SKIP por etapa. Código de saída != 0 se etapa obrigatória falhar.
# Somente dados sintéticos: tenant-homologacao e IPs de documentação (192.0.2.0/24, 198.51.100.0/24).

set -uo pipefail

SELF_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_DIR="${ORISIEM_DIR:-$(cd "${SELF_DIR}/.." && pwd)}"
PYTHON_BIN="${PYTHON_BIN:-$(command -v python3 || true)}"
BASE_URL="${ORISIEM_BASE_URL:-}"
HTTP_TIMEOUT="${ORISIEM_HTTP_TIMEOUT:-5}"
TENANT="tenant-homologacao"

PASSED=0
FAILED=0
SKIPPED=0

usage() {
  cat <<'EOF'
ORI SIEM — smoke test (MVP CLI/local)

Opções:
  --repo-dir CAMINHO   Diretório do repositório (padrão: pasta pai deste script).
  --base-url URL       URL de um serviço HTTP local opcional (health check não obrigatório).
  --timeout SEG        Timeout do health HTTP (padrão: 5).
  -h, --help           Mostra esta ajuda.

OBS: o README não documenta API HTTP; login e tenant são verificados pelo
comportamento real do CLI/código. Health HTTP é apenas informativo.
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --repo-dir) REPO_DIR="${2:?--repo-dir exige um caminho}"; shift ;;
    --base-url) BASE_URL="${2:?--base-url exige uma URL}"; shift ;;
    --timeout) HTTP_TIMEOUT="${2:?--timeout exige segundos}"; shift ;;
    -h|--help) usage; exit 0 ;;
    *) printf 'ERRO: opção desconhecida: %s (use --help)\n' "$1" >&2; exit 2 ;;
  esac
  shift
done

section() { printf '\n--- %s\n' "$*"; }
pass() { PASSED=$((PASSED + 1)); printf 'PASS  %s\n' "$1"; }
fail() {
  FAILED=$((FAILED + 1))
  printf 'FAIL  %s\n' "$1"
  if [[ -n "${2:-}" ]]; then
    printf '%s\n' "$2" | sed -n '1,12p' | sed 's/^/      | /'
  fi
}
skip() { SKIPPED=$((SKIPPED + 1)); printf 'SKIP  %s\n' "$1"; }
info() { printf 'INFO  %s\n' "$1"; }

TMP_TENANT_FILE=""
cleanup() { [[ -n "${TMP_TENANT_FILE}" && -f "${TMP_TENANT_FILE}" ]] && rm -f -- "${TMP_TENANT_FILE}"; }
trap cleanup EXIT

printf 'ORI SIEM — smoke test\n'
printf 'repositório: %s\n' "${REPO_DIR}"

# ------------------------------------------------------------ 1) Python
section "1/8 Python >= 3.11"
if [[ -z "${PYTHON_BIN}" ]] || ! command -v "${PYTHON_BIN}" >/dev/null 2>&1; then
  fail "Python não encontrado (PYTHON_BIN=${PYTHON_BIN:-vazio})"
  printf '\n===== RESUMO =====\nPASS: %d\nFAIL: %d\nSKIP: %d\n\nRESULTADO: FALHOU\n' "${PASSED}" "${FAILED}" "${SKIPPED}"
  exit 1
fi
PY_VERSION="$("${PYTHON_BIN}" -c 'import sys; print(".".join(map(str, sys.version_info[:3])))' 2>/dev/null || echo "desconhecida")"
if "${PYTHON_BIN}" -c 'import sys; sys.exit(0 if sys.version_info[:2] >= (3, 11) else 1)'; then
  pass "Python ${PY_VERSION} (${PYTHON_BIN})"
else
  fail "Python ${PY_VERSION} abaixo do mínimo 3.11"
fi

# ------------------------------------------------------------ 2) import
section "2/8 Import do pacote siem_soar"
HELP_OUT="$(cd "${REPO_DIR}" 2>/dev/null && PYTHONPATH=src "${PYTHON_BIN}" -m siem_soar --help 2>&1 || true)"

out="$(cd "${REPO_DIR}" 2>/dev/null && PYTHONPATH=src "${PYTHON_BIN}" -c 'import siem_soar; print(getattr(siem_soar, "__version__", "sem __version__"))' 2>&1)"
rc=$?
if [[ "${rc}" -eq 0 ]]; then
  pass "import siem_soar (PYTHONPATH=src) — versão do módulo: ${out}"
else
  fail "import siem_soar falhou (rc=${rc})" "${out}"
fi

if [[ -f "${REPO_DIR}/pyproject.toml" ]]; then
  VER_LINE="$(grep -m1 -E '^[[:space:]]*version[[:space:]]*=' "${REPO_DIR}/pyproject.toml" 2>/dev/null || true)"
  [[ -n "${VER_LINE}" ]] && info "pyproject.toml: ${VER_LINE}"
fi

# ------------------------------------------------------------ 3) demo
section "3/8 backend/mvp.py --demo"
if [[ ! -f "${REPO_DIR}/backend/mvp.py" ]]; then
  fail "backend/mvp.py não encontrado em ${REPO_DIR}"
else
  out="$(cd "${REPO_DIR}" && PYTHONPATH=src "${PYTHON_BIN}" backend/mvp.py --demo 2>&1)"
  rc=$?
  if [[ "${rc}" -ne 0 ]]; then
    fail "backend/mvp.py --demo retornou rc=${rc}" "${out}"
  else
    pass "backend/mvp.py --demo executou com sucesso"
    printf '%s\n' "${out}" | sed -n '1,12p' | sed 's/^/      | /'
    if printf '%s\n' "${out}" | grep -qiE 'alert|alerta'; then
      pass "alerta sintético referenciado na saída do demo"
    else
      info "a saída do demo não menciona 'alerta' — geração de alerta não confirmada pelo texto (verificar manualmente)"
    fi
  fi
fi

# ------------------------------------------------------------ 4) ingestão sintética
section "4/8 Ingestão sintética (exemplos/eventos.jsonl)"
EVENTS="${REPO_DIR}/exemplos/eventos.jsonl"
if [[ ! -f "${EVENTS}" ]]; then
  fail "arquivo sintético ausente: exemplos/eventos.jsonl"
else
  out="$(cd "${REPO_DIR}" && PYTHONPATH=src "${PYTHON_BIN}" -m siem_soar --eventos exemplos/eventos.jsonl 2>&1)"
  rc=$?
  if [[ "${rc}" -eq 0 ]]; then
    LINES="$(printf '%s\n' "${out}" | wc -l | tr -d ' ')"
    pass "ingestão de exemplos/eventos.jsonl concluída (rc=0, ${LINES} linha(s) de saída)"
  else
    fail "ingestão de exemplos/eventos.jsonl falhou (rc=${rc})" "${out}"
  fi
fi

# ------------------------------------------------------------ 5) tenant sintético
section "5/8 Tenant sintético (${TENANT})"
if [[ ! -f "${EVENTS}" ]]; then
  fail "sem exemplos/eventos.jsonl para derivar o payload sintético do tenant"
else
  TMP_TENANT_FILE="$(mktemp "${TMPDIR:-/tmp}/orisiem-tenant-XXXXXX.jsonl")"
  TENANT_COUNT="$("${PYTHON_BIN}" - "${TENANT}" "${EVENTS}" "${TMP_TENANT_FILE}" <<'PY'
import json
import pathlib
import sys

tenant, src, dst = sys.argv[1], pathlib.Path(sys.argv[2]), pathlib.Path(sys.argv[3])
rows = []
with src.open(encoding="utf-8") as fh:
    for line in fh:
        line = line.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(obj, dict):
            obj.setdefault("tenant", tenant)
            rows.append(obj)
        if len(rows) >= 3:
            break
if not rows:
    sys.exit("nenhum evento JSON válido em %s" % src)
dst.write_text(
    "\n".join(json.dumps(r, ensure_ascii=False) for r in rows) + "\n",
    encoding="utf-8",
)
print(len(rows))
PY
  )"
  trc=$?
  if [[ "${trc}" -ne 0 || -z "${TENANT_COUNT}" ]]; then
    fail "não foi possível montar o payload sintético do tenant (${TENANT})"
  else
    out="$(cd "${REPO_DIR}" && PYTHONPATH=src "${PYTHON_BIN}" -m siem_soar --eventos "${TMP_TENANT_FILE}" 2>&1)"
    rc=$?
    if [[ "${rc}" -eq 0 ]]; then
      pass "ingestão de ${TENANT_COUNT} evento(s) sintético(s) com tenant=${TENANT} (campo tenant no evento)"
    else
      fail "ingestão do payload sintético do tenant falhou (rc=${rc})" "${out}"
    fi

    if printf '%s' "${HELP_OUT}" | grep -q -- '--tenant'; then
      out2="$(cd "${REPO_DIR}" && PYTHONPATH=src "${PYTHON_BIN}" -m siem_soar --eventos "${TMP_TENANT_FILE}" --tenant "${TENANT}" 2>&1)"
      rc2=$?
      if [[ "${rc2}" -eq 0 ]]; then
        pass "CLI aceita --tenant ${TENANT} (flag detectada em --help)"
      else
        fail "flag --tenant documentada em --help falhou (rc=${rc2})" "${out2}"
      fi
    else
      info "CLI não expõe flag --tenant no --help: tenant verificado como campo do evento sintético"
    fi

    if [[ -d "${REPO_DIR}/tests" ]]; then
      tout="$(cd "${REPO_DIR}" && PYTHONPATH=src "${PYTHON_BIN}" -m unittest discover -s tests -p 'test*.py' -k tenant -v 2>&1)"
      trc2=$?
      if [[ "${trc2}" -ne 0 ]]; then
        fail "testes unitários com 'tenant' falharam" "${tout}"
      elif printf '%s' "${tout}" | grep -q 'Ran 0 tests'; then
        info "nenhum teste unitário com 'tenant' no nome foi encontrado"
      else
        RAN="$(printf '%s' "${tout}" | grep -oE 'Ran [0-9]+ tests?' | tail -1)"
        pass "testes unitários de tenant executados (${RAN})"
      fi
    fi
  fi
fi

# ------------------------------------------------------------ 6) login
section "6/8 Login (verificação honesta)"
info "MVP 0.4.0 é CLI/local: não há endpoint HTTP de login documentado no README."
if [[ -f "${EVENTS}" ]]; then
  if (cd "${REPO_DIR}" && env -i PATH="${PATH}" HOME="${HOME:-/root}" LANG="${LANG:-C.UTF-8}" PYTHONPATH=src "${PYTHON_BIN}" -m siem_soar --eventos exemplos/eventos.jsonl) >/dev/null 2>&1; then
    pass "CLI executa com ambiente limpo, sem credenciais (não há login no fluxo local)"
  else
    info "CLI falhou com ambiente limpo — pode exigir variáveis de ambiente (verifique o README)"
  fi
fi
if [[ -d "${REPO_DIR}/src" ]] && grep -rIlE --include='*.py' '\b(login|authenticate|oauth2|bearer)\b' "${REPO_DIR}/src" >/dev/null 2>&1; then
  info "há referências a login/autenticação em src/ — nenhum endpoint HTTP é testado aqui (API não documentada)"
else
  info "nenhuma referência a login/autenticação encontrada em src/"
fi

# ------------------------------------------------------------ 7) dashboard
section "7/8 Sintaxe do dashboard (node --check)"
APPJS="${REPO_DIR}/frontend/dashboard/app.js"
if [[ ! -f "${APPJS}" ]]; then
  fail "frontend/dashboard/app.js não encontrado"
elif command -v node >/dev/null 2>&1; then
  out="$(node --check "${APPJS}" 2>&1)"
  rc=$?
  if [[ "${rc}" -eq 0 ]]; then
    pass "node --check frontend/dashboard/app.js"
  else
    fail "node --check falhou (rc=${rc})" "${out}"
  fi
else
  skip "node não instalado — sintaxe do dashboard não verificada (instale nodejs >= 18)"
fi

# ------------------------------------------------------------ 8) health HTTP opcional
section "8/8 Health HTTP (opcional, não obrigatório)"
if [[ -z "${BASE_URL}" ]]; then
  skip "não disponível: nenhum --base-url/ORISIEM_BASE_URL informado (MVP CLI/local, sem API HTTP documentada)"
elif ! command -v curl >/dev/null 2>&1; then
  skip "não disponível: curl não instalado"
else
  HEALTH_URL="${BASE_URL%/}/health"
  out="$(curl -fsS --max-time "${HTTP_TIMEOUT}" "${HEALTH_URL}" 2>&1)"
  rc=$?
  if [[ "${rc}" -eq 0 ]]; then
    pass "GET ${HEALTH_URL} respondeu: $(printf '%s' "${out}" | head -c 200)"
  else
    skip "não disponível: GET ${HEALTH_URL} falhou (rc=${rc}) — o pacote continua válido"
  fi
fi

# ------------------------------------------------------------ resumo
printf '\n===== RESUMO =====\n'
printf 'PASS: %d\nFAIL: %d\nSKIP: %d\n' "${PASSED}" "${FAILED}" "${SKIPPED}"
if [[ "${FAILED}" -gt 0 ]]; then
  printf '\nRESULTADO: FALHOU\n'
  exit 1
fi
printf '\nRESULTADO: OK\n'
exit 0