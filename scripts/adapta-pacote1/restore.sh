#!/usr/bin/env bash
# ORI SIEM — restauração com verificação SHA-256 e validação em diretório temporário
#
# Fluxo: 1) confere .sha256  2) testa o tar.gz  3) extrai e valida em diretório
#        temporário  4) só então substitui o alvo (versão atual vai para *.pre-restore-<UTC>).
#
# Uso: sudo bash scripts/restore.sh --from /var/backups/orisiem/orisiem-backup-<UTC>.tar.gz
#                                   [--target /opt/orisiem] [--dry-run] [--yes]

set -Eeuo pipefail

ARCHIVE=""
TARGET_DIR="${ORISIEM_DIR:-/opt/orisiem}"
DRY_RUN=0
ASSUME_YES=0
ALLOW_MISSING_CHECKSUM=0

log()  { printf '==> %s\n' "$*"; }
warn() { printf 'AVISO: %s\n' "$*" >&2; }
die()  { printf 'ERRO: %s\n' "$*" >&2; exit 1; }

usage() {
  cat <<'EOF'
ORI SIEM — restauração com verificação SHA-256

Opções:
  --from CAMINHO          Arquivo .tar.gz gerado por scripts/backup.sh (obrigatório).
  --target CAMINHO        Diretório de destino (padrão: /opt/orisiem).
  --dry-run               Valida checksum e conteúdo, sem substituir nada.
  --yes, -y               Assume "sim" nas confirmações.
  --allow-missing-checksum  Prossegue sem .sha256 (NÃO recomendado).
  -h, --help              Mostra esta ajuda.

O .venv não entra no backup: rode scripts/bootstrap-ubuntu-24.04.sh depois de restaurar.
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --from) ARCHIVE="${2:?--from exige um caminho}"; shift ;;
    --target|--dir) TARGET_DIR="${2:?--target exige um caminho}"; shift ;;
    --dry-run) DRY_RUN=1 ;;
    --yes|-y) ASSUME_YES=1 ;;
    --allow-missing-checksum) ALLOW_MISSING_CHECKSUM=1 ;;
    -h|--help) usage; exit 0 ;;
    *) die "Opção desconhecida: $1 (use --help)" ;;
  esac
  shift
done

confirm() {
  [[ "${DRY_RUN}" -eq 1 || "${ASSUME_YES}" -eq 1 ]] && return 0
  [[ -t 0 ]] || die "Sem terminal interativo: execute com --yes."
  local answer=""
  read -r -p "$1 [s/N] " answer
  [[ "${answer}" =~ ^[sS]$ ]] || die "Operação cancelada pelo usuário."
}

[[ -n "${ARCHIVE}" ]] || die "informe --from CAMINHO/arquivo.tar.gz (use --help)"
[[ -f "${ARCHIVE}" ]] || die "arquivo de backup não encontrado: ${ARCHIVE}"
[[ "${TARGET_DIR}" != "/" && "${TARGET_DIR}" != "" ]] || die "alvo inválido: ${TARGET_DIR}"

ARCHIVE_DIR="$(cd "$(dirname "${ARCHIVE}")" && pwd)"
ARCHIVE_BASE="$(basename "${ARCHIVE}")"
CHECKSUM="${ARCHIVE}.sha256"

# ------------------------------------------------------------ 1) checksum
if [[ -f "${CHECKSUM}" ]]; then
  log "Verificando SHA-256 (${CHECKSUM})"
  ( cd "${ARCHIVE_DIR}" && sha256sum --check "${ARCHIVE_BASE}.sha256" ) \
    || die "checksum não confere: backup corrompido ou arquivo trocado."
else
  if [[ "${ALLOW_MISSING_CHECKSUM}" -eq 1 ]]; then
    warn "arquivo .sha256 ausente — prosseguindo por --allow-missing-checksum (NÃO recomendado)."
  else
    die "checksum ausente: ${CHECKSUM} (use --allow-missing-checksum só se souber o que está fazendo)"
  fi
fi

# ------------------------------------------------------------ 2) sanidade
log "Verificando se o arquivo é um tar.gz legível"
tar -tzf "${ARCHIVE}" >/dev/null || die "arquivo não é um tar.gz válido"

if tar -tzf "${ARCHIVE}" | grep -Eq '(^/|(^|/)\.\.(/|$))'; then
  die "o arquivo contém caminhos absolutos ou '..' — restauração recusada."
fi

# ------------------------------------------------------------ 3) validação em temporário
WORK="$(mktemp -d -t orisiem-restore-XXXXXX)"
cleanup() { [[ -d "${WORK:-}" ]] && rm -rf -- "${WORK}"; }
trap cleanup EXIT

EXTRACT="${WORK}/extract"
mkdir -p "${EXTRACT}"
tar --extract --gzip --file "${ARCHIVE}" --directory="${EXTRACT}" --no-same-owner

FILE_COUNT="$(find "${EXTRACT}" -type f | wc -l | tr -d ' ')"
[[ "${FILE_COUNT}" -gt 0 ]] || die "backup vazio: nenhum arquivo extraído."

REPO_MARKERS=0
for marker in requirements.txt pyproject.toml src/siem_soar backend/mvp.py README.md; do
  if [[ -e "${EXTRACT}/${marker}" ]]; then
    REPO_MARKERS=$((REPO_MARKERS + 1))
  fi
done
[[ "${REPO_MARKERS}" -gt 0 ]] || die "conteúdo extraído não parece ser o repositório ORI SIEM."

log "Validação em diretório temporário concluída"
printf '    arquivos extraídos: %s\n' "${FILE_COUNT}"
printf '    marcadores do repositório encontrados: %s\n' "${REPO_MARKERS}"

if [[ "${DRY_RUN}" -eq 1 ]]; then
  log "[dry-run] validação ok; nada foi substituído em ${TARGET_DIR}"
  exit 0
fi

# ------------------------------------------------------------ 4) substituição
PREV=""
if [[ -e "${TARGET_DIR}" ]]; then
  PREV="${TARGET_DIR}.pre-restore-$(date -u +%Y%m%dT%H%M%SZ)"
  confirm "Substituir ${TARGET_DIR} (versão atual será movida para ${PREV})?"
  mv -- "${TARGET_DIR}" "${PREV}"
else
  confirm "Criar ${TARGET_DIR} a partir do backup?"
  mkdir -p "$(dirname "${TARGET_DIR}")"
fi

if ! mv -- "${EXTRACT}" "${TARGET_DIR}"; then
  if [[ -n "${PREV}" && -d "${PREV}" ]]; then
    mv -- "${PREV}" "${TARGET_DIR}" || true
  fi
  die "falha ao posicionar o conteúdo restaurado; diretório anterior recolocado (${PREV})."
fi

log "Restauração concluída em ${TARGET_DIR}"
if [[ -n "${PREV}" ]]; then
  log "Versão anterior preservada em ${PREV}"
fi
log "Próximo passo: recriar o venv (.venv não entra no backup) com scripts/bootstrap-ubuntu-24.04.sh"