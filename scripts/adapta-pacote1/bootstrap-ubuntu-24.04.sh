#!/usr/bin/env bash
# ORI SIEM — bootstrap idempotente para Ubuntu Server 24.04
#
# Prepara o host para o ORI SIEM 0.4.0 (Python 3.11+, layout src, PyYAML 6.x):
#   1) pacotes base (python3, python3-venv, python3-pip, git, ca-certificates, curl)
#   2) usuário de serviço "orisiem"
#   3) repositório em /opt/orisiem (clone ou fetch + pull --ff-only)
#   4) virtualenv em /opt/orisiem/.venv + requirements.txt
#   5) suíte de testes (unittest discover) e validação do dashboard
# Pode ser executado 2x seguidas sem quebrar o host (todas as etapas verificam antes de agir).
# NÃO cria unit systemd: o MVP 0.4.0 é CLI/local.
#
# Uso: sudo bash scripts/bootstrap-ubuntu-24.04.sh [--dry-run] [--yes]
#        [--repo URL] [--dir /opt/orisiem] [--branch main] [--user orisiem] [--skip-tests]

set -Eeuo pipefail

SELF="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/$(basename "${BASH_SOURCE[0]}")"

# ------------------------------------------------------------ elevação
if [[ "${EUID}" -ne 0 ]]; then
  if [[ " $* " == *" --dry-run "* ]]; then
    printf 'AVISO: --dry-run sem root; verificações de pacotes/usuário podem ficar imprecisas.\n' >&2
  else
    command -v sudo >/dev/null 2>&1 || { printf 'ERRO: execute como root ou instale sudo.\n' >&2; exit 1; }
    printf 'Reexecutando com sudo...\n'
    exec sudo -E bash "${SELF}" "$@"
  fi
fi

# ------------------------------------------------------------ padrões
REPO_URL="${ORISIEM_REPO_URL:-https://github.com/orisiem/orisiem.git}"
INSTALL_DIR="${ORISIEM_DIR:-/opt/orisiem}"
BRANCH="${ORISIEM_BRANCH:-main}"
SERVICE_USER="${ORISIEM_USER:-orisiem}"
PYTHON_MIN="3.11"

DRY_RUN=0
ASSUME_YES=0
SKIP_TESTS=0

log()  { printf '\n==> %s\n' "$*"; }
info() { printf '    %s\n' "$*"; }
warn() { printf 'AVISO: %s\n' "$*" >&2; }
die()  { printf 'ERRO: %s\n' "$*" >&2; exit 1; }

run() {
  if [[ "${DRY_RUN}" -eq 1 ]]; then
    printf '   [dry-run] %s\n' "$*"
  else
    printf '   + %s\n' "$*"
    "$@"
  fi
}

run_sh() {
  if [[ "${DRY_RUN}" -eq 1 ]]; then
    printf '   [dry-run] %s\n' "$1"
  else
    printf '   + %s\n' "$1"
    bash -c "$1"
  fi
}

confirm() {
  [[ "${DRY_RUN}" -eq 1 || "${ASSUME_YES}" -eq 1 ]] && return 0
  [[ -t 0 ]] || die "Sem terminal interativo: execute com --yes para autorizar as alterações."
  local answer=""
  read -r -p "$1 [s/N] " answer
  [[ "${answer}" =~ ^[sS]$ ]] || die "Operação cancelada pelo usuário."
}

usage() {
  cat <<'EOF'
ORI SIEM — bootstrap Ubuntu Server 24.04 (idempotente)

Opções:
  --dry-run         Mostra o que seria feito, sem alterar o sistema.
  --yes, -y         Assume "sim" em todas as confirmações.
  --repo URL        URL do repositório (padrão: https://github.com/orisiem/orisiem.git).
  --dir CAMINHO     Diretório de instalação (padrão: /opt/orisiem).
  --branch NOME     Branch a clonar/atualizar (padrão: main).
  --user NOME       Usuário de serviço (padrão: orisiem).
  --skip-tests      Não executa unittest discover nem scripts/smoke-test.sh.
  -h, --help        Mostra esta ajuda.

O MVP 0.4.0 é CLI/local: nenhuma unit systemd é criada por este script.
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --dry-run) DRY_RUN=1 ;;
    --yes|-y) ASSUME_YES=1 ;;
    --skip-tests) SKIP_TESTS=1 ;;
    --repo) REPO_URL="${2:?--repo exige uma URL}"; shift ;;
    --dir) INSTALL_DIR="${2:?--dir exige um caminho}"; shift ;;
    --branch) BRANCH="${2:?--branch exige um nome}"; shift ;;
    --user) SERVICE_USER="${2:?--user exige um nome}"; shift ;;
    -h|--help) usage; exit 0 ;;
    *) die "Opção desconhecida: $1 (use --help)" ;;
  esac
  shift
done

log "Configuração"
info "repositório: ${REPO_URL}"
info "destino:     ${INSTALL_DIR}"
info "branch:      ${BRANCH}"
info "usuário:     ${SERVICE_USER}"
info "python mín.: ${PYTHON_MIN}+"
if [[ "${DRY_RUN}" -eq 1 ]]; then info "modo:        dry-run (nada será alterado)"; fi

# ------------------------------------------------------------ 0) SO
if [[ -r /etc/os-release ]]; then
  # shellcheck disable=SC1091
  . /etc/os-release
  if [[ "${ID:-}" != "ubuntu" || "${VERSION_ID:-}" != "24.04" ]]; then
    warn "Sistema detectado: ${PRETTY_NAME:-desconhecido}. Este script foi escrito para Ubuntu Server 24.04; prossiga por sua conta."
  else
    info "SO: ${PRETTY_NAME:-Ubuntu 24.04}"
  fi
fi

# ------------------------------------------------------------ 1) pacotes
APT_PACKAGES=(ca-certificates curl git python3 python3-venv python3-pip)
missing=()
for pkg in "${APT_PACKAGES[@]}"; do
  if ! dpkg -s "${pkg}" >/dev/null 2>&1; then
    missing+=("${pkg}")
  fi
done

if [[ "${#missing[@]}" -eq 0 ]]; then
  log "Pacotes APT já instalados (${APT_PACKAGES[*]})"
else
  log "Pacotes APT ausentes: ${missing[*]}"
  confirm "Instalar pacotes via apt-get?"
  run env DEBIAN_FRONTEND=noninteractive apt-get update -qq
  run env DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends "${missing[@]}"
fi

# ------------------------------------------------------------ 2) Python
PYTHON_BIN="$(command -v python3 || true)"
[[ -n "${PYTHON_BIN}" ]] || die "python3 não encontrado após a etapa de pacotes."
PY_VERSION="$("${PYTHON_BIN}" -c 'import sys; print(".".join(map(str, sys.version_info[:3])))')"
if ! "${PYTHON_BIN}" - "${PYTHON_MIN}" <<'PY'
import sys
need = tuple(int(part) for part in sys.argv[1].split("."))
sys.exit(0 if sys.version_info[:2] >= need else 1)
PY
then
  die "Python ${PY_VERSION} é anterior a ${PYTHON_MIN}. O Ubuntu 24.04 traz Python 3.12; verifique as fontes do apt."
fi
log "Python validado"
info "${PY_VERSION} em ${PYTHON_BIN}"

# ------------------------------------------------------------ 3) usuário
if id -u "${SERVICE_USER}" >/dev/null 2>&1; then
  log "Usuário de serviço já existe: ${SERVICE_USER}"
else
  log "Criando usuário de serviço: ${SERVICE_USER}"
  confirm "Criar usuário de sistema ${SERVICE_USER}?"
  run useradd --system --home-dir "${INSTALL_DIR}" --no-create-home --shell /usr/sbin/nologin "${SERVICE_USER}"
fi

# ------------------------------------------------------------ 4) repositório
if [[ -e "${INSTALL_DIR}" && ! -d "${INSTALL_DIR}" ]]; then
  die "${INSTALL_DIR} existe e não é um diretório."
fi
run install -d -m 0755 "${INSTALL_DIR}"

if [[ -d "${INSTALL_DIR}/.git" ]]; then
  log "Repositório já presente — atualizando (${BRANCH})"
  confirm "Atualizar o repositório em ${INSTALL_DIR} (fetch + checkout + pull --ff-only)?"
  if ! git config --global --get-all safe.directory 2>/dev/null | grep -Fxq "${INSTALL_DIR}"; then
    run git config --global --add safe.directory "${INSTALL_DIR}"
  fi
  run git -C "${INSTALL_DIR}" fetch --prune origin
  run git -C "${INSTALL_DIR}" checkout "${BRANCH}"
  run git -C "${INSTALL_DIR}" pull --ff-only origin "${BRANCH}"
else
  log "Clonando ${REPO_URL} (branch ${BRANCH})"
  confirm "Clonar ${REPO_URL} em ${INSTALL_DIR}?"
  run git clone --branch "${BRANCH}" --single-branch "${REPO_URL}" "${INSTALL_DIR}"
fi

# ------------------------------------------------------------ 5) venv + dependências
VENV_DIR="${INSTALL_DIR}/.venv"
VENV_PY="${VENV_DIR}/bin/python"

if [[ "${DRY_RUN}" -eq 0 && ! -f "${INSTALL_DIR}/requirements.txt" ]]; then
  die "requirements.txt ausente em ${INSTALL_DIR} — sem ele não é possível instalar PyYAML 6.x e demais dependências."
fi

if [[ -x "${VENV_PY}" ]]; then
  log "Virtualenv já existe: ${VENV_DIR}"
else
  log "Criando virtualenv: ${VENV_DIR}"
  confirm "Criar virtualenv em ${VENV_DIR}?"
  run "${PYTHON_BIN}" -m venv "${VENV_DIR}"
fi

log "Instalando dependências (requirements.txt)"
run "${VENV_PY}" -m pip install --upgrade --quiet pip
run "${VENV_PY}" -m pip install --requirement "${INSTALL_DIR}/requirements.txt"

if [[ "${DRY_RUN}" -eq 0 ]]; then
  YAML_VER="$("${VENV_PY}" -c 'import yaml; print(yaml.__version__)' 2>/dev/null || true)"
  if [[ -n "${YAML_VER}" ]]; then
    info "PyYAML no venv: ${YAML_VER}"
  else
    warn "PyYAML não pôde ser importado no venv."
  fi
fi

# ------------------------------------------------------------ 6) testes
if [[ "${SKIP_TESTS}" -eq 1 ]]; then
  log "Testes ignorados (--skip-tests)"
else
  log "Executando suíte Python (unittest discover)"
  # O README registra 286 testes em 25/12/2026; o número real é o que a execução informar.
  run_sh "cd '${INSTALL_DIR}' && PYTHONPATH=src '${VENV_PY}' -m unittest discover -s tests -v"
fi

# ------------------------------------------------------------ 7) dashboard
log "Validação de sintaxe do dashboard"
if [[ "${DRY_RUN}" -eq 1 ]]; then
  printf '   [dry-run] node --check %s/frontend/dashboard/app.js\n' "${INSTALL_DIR}"
elif [[ ! -f "${INSTALL_DIR}/frontend/dashboard/app.js" ]]; then
  warn "frontend/dashboard/app.js não encontrado em ${INSTALL_DIR}."
elif command -v node >/dev/null 2>&1; then
  run node --check "${INSTALL_DIR}/frontend/dashboard/app.js"
else
  warn "node não instalado: sintaxe do dashboard não verificada. Instale nodejs >= 18 e rode: node --check frontend/dashboard/app.js"
fi

# ------------------------------------------------------------ 8) validação funcional
if [[ "${DRY_RUN}" -eq 0 ]]; then
  if [[ -f "${INSTALL_DIR}/backend/mvp.py" ]]; then
    log "Validando backend/mvp.py --demo"
    run_sh "cd '${INSTALL_DIR}' && PYTHONPATH=src '${VENV_PY}' backend/mvp.py --demo"
  else
    warn "backend/mvp.py não encontrado em ${INSTALL_DIR}."
  fi

  if [[ "${SKIP_TESTS}" -eq 0 && -f "${INSTALL_DIR}/scripts/smoke-test.sh" ]]; then
    log "Executando scripts/smoke-test.sh"
    run_sh "cd '${INSTALL_DIR}' && bash scripts/smoke-test.sh --repo-dir '${INSTALL_DIR}'"
  fi
fi

# ------------------------------------------------------------ 9) permissões
log "Ajustando permissões para ${SERVICE_USER}"
run chown -R "${SERVICE_USER}:${SERVICE_USER}" "${INSTALL_DIR}"

log "Bootstrap concluído"
info "código:   ${INSTALL_DIR}"
info "venv:     ${VENV_DIR}"
info "execução: cd ${INSTALL_DIR} && PYTHONPATH=src ${VENV_PY} -m siem_soar --eventos exemplos/eventos.jsonl"
info "nenhuma unit systemd foi criada (MVP CLI/local)."