#!/usr/bin/env bash
# ORI SIEM — backup com checksum SHA-256 (arquivo .sha256 ao lado do .tar.gz)
#
# Uso: sudo bash scripts/backup.sh [--source /opt/orisiem] [--dest /var/backups/orisiem]
#                                  [--keep 7] [--dry-run] [--yes]

set -Eeuo pipefail

SOURCE_DIR="${ORISIEM_DIR:-/opt/orisiem}"
DEST_DIR="${ORISIEM_BACKUP_DIR:-/var/backups/orisiem}"
KEEP="${ORISIEM_BACKUP_KEEP:-7}"
DRY_RUN=0
ASSUME_YES=0

log()  { printf '==> %s\n' "$*"; }
warn() { printf 'AVISO: %s\n' "$*" >&2; }
die()  { printf 'ERRO: %s\n' "$*" >&2; exit 1; }

usage() {
  cat <<'EOF'
ORI SIEM — backup com checksum SHA-256

Opções:
  --source CAMINHO   Diretório a salvar (padrão: /opt/orisiem).
  --dest CAMINHO     Diretório dos backups (padrão: /var/backups/orisiem).
  --keep N           Quantos backups manter (padrão: 7).
  --dry-run          Mostra o que seria feito, sem gravar nada.
  --yes, -y          Assume "sim" nas confirmações.
  -h, --help         Mostra esta ajuda.

Exclui .git, .venv, caches e node_modules. Gera orisiem-backup-<UTC>.tar.gz + .sha256.
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --source|--dir) SOURCE_DIR="${2:?--source exige um caminho}"; shift ;;
    --dest) DEST_DIR="${2:?--dest exige um caminho}"; shift ;;
    --keep) KEEP="${2:?--keep exige um número}"; shift ;;
    --dry-run) DRY_RUN=1 ;;
    --yes|-y) ASSUME_YES=1 ;;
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

[[ -d "${SOURCE_DIR}" ]] || die "diretório de origem não encontrado: ${SOURCE_DIR}"
[[ "${KEEP}" =~ ^[0-9]+$ && "${KEEP}" -ge 1 ]] || die "--keep precisa ser um inteiro >= 1"

TS="$(date -u +%Y%m%dT%H%M%SZ)"
NAME="orisiem-backup-${TS}.tar.gz"
ARCHIVE="${DEST_DIR}/${NAME}"
CHECKSUM="${ARCHIVE}.sha256"

if [[ "${DRY_RUN}" -eq 1 ]]; then
  log "[dry-run] criaria ${ARCHIVE} a partir de ${SOURCE_DIR}"
  log "[dry-run] geraria ${CHECKSUM} (sha256sum) e manteria os ${KEEP} backups mais recentes"
  exit 0
fi

confirm "Criar backup de ${SOURCE_DIR} em ${ARCHIVE}?"
mkdir -p "${DEST_DIR}"
chmod 700 "${DEST_DIR}"

TMP="${DEST_DIR}/.${NAME}.tmp"
trap 'rm -f -- "${TMP}"' EXIT

log "Empacotando ${SOURCE_DIR} (excluindo .git, .venv, caches, node_modules)"
tar --create --gzip --file "${TMP}" \
  --directory="${SOURCE_DIR}" \
  --exclude='./.git' \
  --exclude='./.venv' \
  --exclude='./node_modules' \
  --exclude='__pycache__' \
  --exclude='*.pyc' \
  --exclude='./.ruff_cache' \
  --exclude='./.mypy_cache' \
  --exclude='./.pytest_cache' \
  --exclude='./.coverage' \
  .

mv -- "${TMP}" "${ARCHIVE}"
chmod 600 "${ARCHIVE}"

log "Gerando checksum SHA-256"
( cd "${DEST_DIR}" && sha256sum "${NAME}" > "${NAME}.sha256" )
chmod 600 "${CHECKSUM}"

log "Verificando o checksum recém-gerado"
( cd "${DEST_DIR}" && sha256sum --check --status "${NAME}.sha256" ) \
  || die "checksum inválido após a geração — backup descartado: ${ARCHIVE}"

log "Backup criado"
du -h -- "${ARCHIVE}" | sed 's/^/    /'
printf '    sha256: %s\n' "$(cut -d' ' -f1 "${CHECKSUM}")"

mapfile -t backups < <(ls -1t "${DEST_DIR}"/orisiem-backup-*.tar.gz 2>/dev/null || true)
if [[ "${#backups[@]}" -gt "${KEEP}" ]]; then
  log "Rotação: mantendo os ${KEEP} backups mais recentes"
  for old in "${backups[@]:${KEEP}}"; do
    log "Removendo backup antigo: ${old}"
    rm -f -- "${old}" "${old}.sha256"
  done
fi