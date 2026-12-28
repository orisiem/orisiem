#!/usr/bin/env bash
# Instalador do verificador de atualizacoes do ORI SIEM (upgrade + downgrade,
# analise de impacto, snapshot obrigatorio, relatorio final e producao).
# Nao substitui o pacote ori-update existente: apenas adiciona o novo modulo.

set -euo pipefail

ORI_ROOT="${ORI_ROOT:-/opt/ori-siem}"
PREFIX="${PREFIX:-/usr/local}"
LIB_DIR="${PREFIX}/lib/ori-update-watch"
PYTHON="${PYTHON:-python3}"
SRC_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

log() { printf '[ori-update-watch] %s\n' "$*"; }

if [ "$(id -u)" -ne 0 ]; then
  log "execute como root"
  exit 1
fi

log "instalando modulo Python em ${LIB_DIR}"
mkdir -p "${LIB_DIR}" "${PREFIX}/bin"
cp -r "${SRC_DIR}/ori_update_watch" "${LIB_DIR}/"

log "criando diretorios de trabalho em ${ORI_ROOT}"
mkdir -p "${ORI_ROOT}/var/audit" \
         "${ORI_ROOT}/var/backups" \
         "${ORI_ROOT}/var/snapshots" \
         "${ORI_ROOT}/var/www" \
         "${ORI_ROOT}/var/runtime" \
         "${ORI_ROOT}/var/staging" \
         "${ORI_ROOT}/var/reports" \
         "${ORI_ROOT}/var/data" \
         "${ORI_ROOT}/releases" \
         "${ORI_ROOT}/modulos" \
         "${ORI_ROOT}/core" \
         "${ORI_ROOT}/etc"

log "criando wrapper de CLI"
cat > "${PREFIX}/bin/ori-update" <<EOF
#!/usr/bin/env bash
export PYTHONPATH="${LIB_DIR}\${PYTHONPATH:+:\$PYTHONPATH}"
exec ${PYTHON} -m ori_update_watch.cli "\$@"
EOF
chmod 0755 "${PREFIX}/bin/ori-update"

if [ ! -f "${ORI_ROOT}/etc/update-watch.json" ]; then
  log "criando configuracao padrao"
  cat > "${ORI_ROOT}/etc/update-watch.json" <<EOF
{
  "root": "${ORI_ROOT}",
  "tenant_id": "global",
  "release_manifest_url": "",
  "changelog_url": "",
  "status_path": "var/www/update-status.json",
  "releases_dir": "releases",
  "production_release_path": "var/production-release.json",
  "report_json_path": "var/reports/relatorio-instalacao.json",
  "report_md_path": "var/reports/relatorio-instalacao.md",
  "snapshots_dir": "var/snapshots",
  "snapshot_keep_min": 3,
  "snapshot_space_factor": 1.2,
  "snapshot_min_free_mb": 256,
  "snapshot_targets": [
    "VERSION",
    "CHANGELOG.md",
    "core",
    "modulos",
    "etc",
    "var/data",
    "var/production-release.json"
  ],
  "thresholds": {
    "cpu_percent": 85,
    "mem_percent": 85,
    "disk_percent": 85,
    "ingest_queue": 1000,
    "pipeline_latency_ms": 500,
    "eps_min": 50,
    "quarantine_events": 50
  },
  "smoke_commands": [],
  "backup_paths": ["VERSION", "CHANGELOG.md", "modulos", "core", "var/production-release.json"]
}
EOF
  chmod 0640 "${ORI_ROOT}/etc/update-watch.json"
fi

if [ ! -f "${ORI_ROOT}/var/production-release.json" ] && [ -f "${ORI_ROOT}/VERSION" ]; then
  log "semeando production-release.json a partir do VERSION atual"
  CURRENT_VERSION="$(tr -d ' \n' < "${ORI_ROOT}/VERSION")"
  cat > "${ORI_ROOT}/var/production-release.json" <<EOF
{
  "schema": "ori.production.release/v1",
  "version": "${CURRENT_VERSION}",
  "installed_at": "$(date -u +%Y-%m-%dT%H:%M:%S+00:00)",
  "previous_version": "",
  "backup_id": "",
  "operation": "seed",
  "tenant_id": "global",
  "snapshot_id": ""
}
EOF
  chmod 0640 "${ORI_ROOT}/var/production-release.json"
fi

log "instalando unidades systemd"
install -m 0644 "${SRC_DIR}/systemd/ori-update-check.service" /etc/systemd/system/
install -m 0644 "${SRC_DIR}/systemd/ori-update-check.timer" /etc/systemd/system/

log "instalando assets do banner"
mkdir -p "${ORI_ROOT}/var/www/assets/js" "${ORI_ROOT}/var/www/assets/css"
install -m 0644 "${SRC_DIR}/web/update-banner.js" "${ORI_ROOT}/var/www/assets/js/"
install -m 0644 "${SRC_DIR}/web/update-banner.css" "${ORI_ROOT}/var/www/assets/css/"

systemctl daemon-reload
systemctl enable --now ori-update-check.timer

log "verificacao inicial (somente leitura)"
"${PREFIX}/bin/ori-update" check \
  --config "${ORI_ROOT}/etc/update-watch.json" \
  --write-status || true

log "instalacao concluida"
log "comandos: check | plan | impact --to X.Y.Z | snapshot --list | apply --approve --approver <nome> | downgrade --to X.Y.Z --approve --approver <nome> | status | rollback --backup <snapshot-id> --approve --approver <nome>"