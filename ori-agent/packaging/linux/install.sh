#!/usr/bin/env bash
# ============================================================================
# ORI AGENT — instalador e desinstalador para Linux (alvo padrão: Ubuntu Server)
#
# Uso:
#   sudo ./install.sh install
#   sudo ./install.sh upgrade
#   sudo ./install.sh status
#   sudo ./install.sh uninstall [--keep-evidence]
#   ./install.sh version
#
# Variáveis de ambiente opcionais na instalação:
#   ORI_TENANT_ID       identificador do tenant
#   ORI_HOST_ID         identificador do host (padrão: hostname curto)
#   ORI_SERVER_URL      URL do servidor de ingestão (padrão: https://ingest.ori.local)
#   ORI_TOKEN           token por tenant/host (gravado em /var/lib/ori-agent/token)
#   ORI_POLICY_KEY_ID   identificador da chave de assinatura de política (padrão: k1)
#   ORI_POLICY_KEY_HEX  chave HMAC-SHA256 em hexadecimal
#   PYTHON_BIN          interpretador Python 3.11+ (padrão: python3)
# ============================================================================
set -euo pipefail

PROGRAM="ori-agent"
SERVICE_NAME="ori-agent.service"
SERVICE_USER="ori-agent"
SERVICE_GROUP="ori-agent"
INSTALL_DIR="/opt/ori-agent"
CONFIG_DIR="/etc/ori-agent"
CONFIG_FILE="${CONFIG_DIR}/config.json"
DATA_DIR="/var/lib/ori-agent"
UNIT_DEST="/etc/systemd/system/${SERVICE_NAME}"
PYTHON_BIN="${PYTHON_BIN:-python3}"
PYTHON_ABS=""

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
KEEP_EVIDENCE=0

log()  { printf '[%s] %s\n' "$PROGRAM" "$*"; }
warn() { printf '[%s] AVISO: %s\n' "$PROGRAM" "$*" >&2; }
die()  { printf '[%s] ERRO: %s\n' "$PROGRAM" "$*" >&2; exit 1; }

require_root() {
  [ "$(id -u)" -eq 0 ] || die "execute como root (sudo)."
}

check_systemd() {
  command -v systemctl >/dev/null 2>&1 || die "systemctl não encontrado: sistema sem systemd."
}

check_python() {
  command -v "$PYTHON_BIN" >/dev/null 2>&1 || die "interpretador não encontrado: ${PYTHON_BIN}"
  PYTHON_ABS="$(command -v "$PYTHON_BIN")"
  local version major minor
  version="$("$PYTHON_ABS" -c 'import sys; print("%d.%d" % sys.version_info[:2])')"
  major="${version%%.*}"
  minor="${version##*.}"
  if [ "$major" -lt 3 ] || { [ "$major" -eq 3 ] && [ "$minor" -lt 11 ]; }; then
    die "Python 3.11+ é obrigatório (encontrado ${version})."
  fi
  log "Interpretador: ${PYTHON_ABS} (Python ${version})."
}

check_sources() {
  [ -d "${REPO_ROOT}/ori_agent" ] || die "diretório ori_agent/ não encontrado em ${REPO_ROOT}."
  [ -f "${SCRIPT_DIR}/${SERVICE_NAME}" ] || die "unidade systemd ausente em ${SCRIPT_DIR}."
}

create_user() {
  if id -u "$SERVICE_USER" >/dev/null 2>&1; then
    log "Usuário de sistema ${SERVICE_USER} já existe."
  else
    useradd --system --no-create-home --home-dir "$DATA_DIR" \
            --shell /usr/sbin/nologin "$SERVICE_USER"
    log "Usuário de sistema ${SERVICE_USER} criado."
  fi
  if getent group "$SERVICE_GROUP" >/dev/null 2>&1; then
    :
  else
    groupadd --system "$SERVICE_GROUP"
  fi
}

install_code() {
  install -d -m 0755 "$INSTALL_DIR"
  rm -rf "${INSTALL_DIR}/ori_agent"
  cp -R "${REPO_ROOT}/ori_agent" "${INSTALL_DIR}/ori_agent"
  find "${INSTALL_DIR}/ori_agent" -type d -name '__pycache__' -prune -exec rm -rf {} +
  find "${INSTALL_DIR}/ori_agent" -type f -name '*.pyc' -delete
  if [ -d "${REPO_ROOT}/docs" ]; then
    rm -rf "${INSTALL_DIR}/docs"
    install -d -m 0755 "${INSTALL_DIR}/docs"
    cp -R "${REPO_ROOT}/docs/." "${INSTALL_DIR}/docs/"
  fi
  chown -R root:root "$INSTALL_DIR"
  chmod -R go-w "$INSTALL_DIR"
  log "Código instalado em ${INSTALL_DIR}."
}

generate_manifest() {
  "$PYTHON_ABS" - "$INSTALL_DIR" <<'PY'
import hashlib, json, os, sys
root = sys.argv[1]
base = os.path.join(root, "ori_agent")
files = {}
for dirpath, _dirnames, names in os.walk(base):
    for name in sorted(names):
        if not name.endswith(".py"):
            continue
        full = os.path.join(dirpath, name)
        rel = os.path.relpath(full, root)
        digest = hashlib.sha256()
        with open(full, "rb") as fh:
            for chunk in iter(lambda: fh.read(1 << 20), b""):
                digest.update(chunk)
        files[rel] = digest.hexdigest()
out = os.path.join(root, "manifest.json")
with open(out, "w", encoding="utf-8") as fh:
    json.dump({"root": root, "files": files}, fh, indent=2, sort_keys=True)
PY
  chmod 0644 "${INSTALL_DIR}/manifest.json"
  log "Manifesto de integridade gerado em ${INSTALL_DIR}/manifest.json."
}

install_config() {
  install -d -m 0750 -o root -g "$SERVICE_GROUP" "$CONFIG_DIR"
  install -d -m 0700 -o "$SERVICE_USER" -g "$SERVICE_GROUP" "$DATA_DIR"

  if [ -f "$CONFIG_FILE" ]; then
    log "Configuração existente preservada: ${CONFIG_FILE}."
  else
    ORI_TENANT_ID="${ORI_TENANT_ID:-}" \
    ORI_HOST_ID="${ORI_HOST_ID:-$(hostname -s 2>/dev/null || hostname)}" \
    ORI_SERVER_URL="${ORI_SERVER_URL:-https://ingest.ori.local}" \
    ORI_POLICY_KEY_ID="${ORI_POLICY_KEY_ID:-k1}" \
    ORI_POLICY_KEY_HEX="${ORI_POLICY_KEY_HEX:-}" \
    "$PYTHON_ABS" - "$CONFIG_FILE" <<'PY'
import json, os, sys

path = sys.argv[1]
key_id = os.environ.get("ORI_POLICY_KEY_ID", "k1")
key_hex = os.environ.get("ORI_POLICY_KEY_HEX", "")
data = {
    "tenant_id": os.environ.get("ORI_TENANT_ID", ""),
    "host_id": os.environ.get("ORI_HOST_ID", ""),
    "data_dir": "/var/lib/ori-agent",
    "server": {
        "base_url": os.environ.get("ORI_SERVER_URL", "https://ingest.ori.local"),
        "ca_file": "/etc/ori-agent/ca.pem",
        "client_cert": "/etc/ori-agent/client.pem",
        "client_key": "/etc/ori-agent/client.key",
        "timeout_seconds": 15,
        "verify": True,
    },
    "token_file": "token",
    "heartbeat_seconds": 60,
    "policy_poll_seconds": 60,
    "log_level": "info",
    "quiet_mode": False,
    "max_queue_mb": 500,
    "min_free_mb": 200,
    "batch_bytes": 524288,
    "batch_events": 500,
    "flush_seconds": 5,
    "poll_interval_seconds": 1.0,
    "policy_keys": {key_id: key_hex},
    "integrity_manifest": "/opt/ori-agent/manifest.json",
}
with open(path, "w", encoding="utf-8") as fh:
    json.dump(data, fh, ensure_ascii=False, indent=2)
PY
    chown root:"$SERVICE_GROUP" "$CONFIG_FILE"
    chmod 0640 "$CONFIG_FILE"
    log "Configuração criada em ${CONFIG_FILE}."

    [ -n "${ORI_TENANT_ID:-}" ] || warn "ORI_TENANT_ID não informado: edite tenant_id em ${CONFIG_FILE}."
    [ -n "${ORI_POLICY_KEY_HEX:-}" ] || warn "ORI_POLICY_KEY_HEX não informado: políticas serão rejeitadas até configurar a chave."
  fi

  if [ -n "${ORI_TOKEN:-}" ]; then
    printf '%s\n' "$ORI_TOKEN" > "${DATA_DIR}/token"
    chown "$SERVICE_USER:$SERVICE_GROUP" "${DATA_DIR}/token"
    chmod 0600 "${DATA_DIR}/token"
    log "Token gravado em ${DATA_DIR}/token."
  elif [ ! -f "${DATA_DIR}/token" ]; then
    warn "Token ausente em ${DATA_DIR}/token: o agente não enviará dados até o registro."
  fi
}

install_unit() {
  sed "s|/usr/bin/python3|${PYTHON_ABS}|g" "${SCRIPT_DIR}/${SERVICE_NAME}" > "$UNIT_DEST"
  chown root:root "$UNIT_DEST"
  chmod 0644 "$UNIT_DEST"
  systemctl daemon-reload
  log "Unidade systemd instalada em ${UNIT_DEST}."
}

enable_service() {
  systemctl enable "${SERVICE_NAME}" >/dev/null
  systemctl restart "${SERVICE_NAME}"
  log "Serviço ${SERVICE_NAME} habilitado e iniciado."
}

run_self_test() {
  log "Executando auto-teste do agente..."
  if PYTHONPATH="$INSTALL_DIR" "$PYTHON_ABS" -m ori_agent self-test >/tmp/ori-agent-selftest.json 2>&1; then
    log "Auto-teste: OK."
  else
    warn "Auto-teste retornou falha. Veja /tmp/ori-agent-selftest.json."
  fi
}

cmd_install() {
  require_root
  check_systemd
  check_python
  check_sources
  create_user
  install_code
  generate_manifest
  install_config
  install_unit
  run_self_test
  enable_service
  log "Instalação concluída. Verifique com: systemctl status ${SERVICE_NAME}"
}

cmd_upgrade() {
  require_root
  check_systemd
  check_python
  check_sources
  [ -f "$CONFIG_FILE" ] || die "configuração ausente em ${CONFIG_FILE}: rode 'install' primeiro."
  systemctl stop "${SERVICE_NAME}" 2>/dev/null || true
  install_code
  generate_manifest
  install_unit
  run_self_test
  systemctl start "${SERVICE_NAME}"
  log "Atualização concluída. Configuração e dados preservados."
}

cmd_status() {
  systemctl status "${SERVICE_NAME}" --no-pager || true
  printf '\n--- últimas linhas do journal ---\n'
  journalctl -u "${SERVICE_NAME}" -n 30 --no-pager || true
  if [ -x "$PYTHON_ABS" ] && [ -d "$INSTALL_DIR/ori_agent" ]; then
    printf '\n--- integridade da trilha de auditoria ---\n'
    PYTHONPATH="$INSTALL_DIR" "$PYTHON_ABS" -m ori_agent verify-audit \
      --config "$CONFIG_FILE" 2>/dev/null || true
  fi
}

cmd_uninstall() {
  require_root
  check_systemd

  if [ -d "$DATA_DIR" ] && [ "$KEEP_EVIDENCE" -eq 1 ]; then
    local backup="/var/backups/ori-agent-$(date -u +%Y%m%dT%H%M%SZ)"
    install -d -m 0700 /var/backups
    cp -a "$DATA_DIR" "$backup"
    chmod -R go-rwx "$backup"
    log "Evidências preservadas em ${backup}."
  fi

  systemctl disable --now "${SERVICE_NAME}" 2>/dev/null || true
  rm -f "$UNIT_DEST"
  systemctl daemon-reload

  case "$INSTALL_DIR" in
    /opt/ori-agent) rm -rf "$INSTALL_DIR" ;;
    *) die "caminho de instalação inesperado: ${INSTALL_DIR}" ;;
  esac
  case "$CONFIG_DIR" in
    /etc/ori-agent) rm -rf "$CONFIG_DIR" ;;
    *) die "caminho de configuração inesperado: ${CONFIG_DIR}" ;;
  esac
  case "$DATA_DIR" in
    /var/lib/ori-agent) rm -rf "$DATA_DIR" ;;
    *) die "caminho de dados inesperado: ${DATA_DIR}" ;;
  esac

  if id -u "$SERVICE_USER" >/dev/null 2>&1; then
    userdel "$SERVICE_USER" 2>/dev/null || warn "não foi possível remover o usuário ${SERVICE_USER}."
  fi

  log "Desinstalação concluída. Nenhum arquivo do agente permanece."
}

cmd_version() {
  printf '%s 1.0.0 — esquema ori-ecs/v1 — protocolo v1\n' "$PROGRAM"
}

usage() {
  cat <<EOF
ORI AGENT — instalador Linux

  install                     instala, cria serviço e inicia
  upgrade                     substitui o código preservando configuração e dados
  status                      mostra serviço, journal e integridade da auditoria
  uninstall [--keep-evidence] remove tudo (opcionalmente preserva evidências)
  version                     mostra a versão do instalador

Variáveis: ORI_TENANT_ID ORI_HOST_ID ORI_SERVER_URL ORI_TOKEN
           ORI_POLICY_KEY_ID ORI_POLICY_KEY_HEX PYTHON_BIN
EOF
}

main() {
  local command="${1:-}"
  shift || true
  case "$command" in
    install)   cmd_install ;;
    upgrade)   cmd_upgrade ;;
    status)    cmd_status ;;
    uninstall)
      for arg in "$@"; do
        [ "$arg" = "--keep-evidence" ] && KEEP_EVIDENCE=1
      done
      cmd_uninstall
      ;;
    version)   cmd_version ;;
    *)         usage; exit 1 ;;
  esac
}

main "$@"