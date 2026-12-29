#!/usr/bin/env bash
# Instalador idempotente do ORI SIEM para Ubuntu Server (também aceita Debian).
# Não contém segredos padrão e não expõe o dashboard por padrão: bind em 127.0.0.1.
# Backup com checksum SHA-256 e cifra opcional (GPG simétrico AES-256);
# restore valida checksum e conteúdo do arquivo antes de extrair.
set -Eeuo pipefail
umask 027

COMMAND=""
DRY_RUN=0
ASSUME_YES=0
MODE="lab"
RUNTIME="native"
BIND_ADDRESS="127.0.0.1"
PORT="8080"
ENABLE_UFW=0
UFW_SOURCE=""
ACK_NO_TLS=0
PURGE=0
ROOT_PREFIX=""
CONTAINER_IMAGE="python:3.12-slim"
ENCRYPT=0
PASSPHRASE_FILE=""
BACKUP_FILE=""
ALLOW_MISSING_CHECKSUM=0
KEEP_BACKUPS=0
NO_HEALTHCHECK=0
WAIT_SECONDS=""

# Quais opções vieram da linha de comando (vencem a configuração instalada).
EXPLICIT_MODE=0 EXPLICIT_RUNTIME=0 EXPLICIT_BIND=0 EXPLICIT_PORT=0
EXPLICIT_UFW=0 EXPLICIT_IMAGE=0

SERVICE_USER="ori-siem"
SERVICE_GROUP="ori-siem"
SERVICE_NAME="ori-siem.service"
HEALTH_SERVICE_NAME="ori-siem-healthcheck.service"
HEALTH_TIMER_NAME="ori-siem-healthcheck.timer"
SOURCE_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"

# Caminhos finais no host (usados dentro de units/config/compose mesmo em staging).
FINAL_PREFIX="/opt/ori-siem"
FINAL_APP_DIR="${FINAL_PREFIX}/app"
FINAL_VENV_DIR="${FINAL_PREFIX}/venv"
FINAL_CONFIG_DIR="/etc/ori-siem"
FINAL_CONFIG_FILE="${FINAL_CONFIG_DIR}/ori-siem.env"
FINAL_DATA_DIR="/var/lib/ori-siem"
FINAL_LOG_DIR="/var/log/ori-siem"
FINAL_BACKUP_DIR="/var/backups/ori-siem"
FINAL_SYSTEMD_DIR="/etc/systemd/system"

# Caminhos reais de escrita (ROOT_PREFIX + caminho final em modo staging).
PREFIX="$FINAL_PREFIX" APP_DIR="$FINAL_APP_DIR" VENV_DIR="$FINAL_VENV_DIR"
CONFIG_DIR="$FINAL_CONFIG_DIR" CONFIG_FILE="$FINAL_CONFIG_FILE"
DATA_DIR="$FINAL_DATA_DIR" LOG_DIR="$FINAL_LOG_DIR"
BACKUP_DIR="$FINAL_BACKUP_DIR" SYSTEMD_DIR="$FINAL_SYSTEMD_DIR"

PREV_RUNTIME="" PREV_UFW_SOURCE="" PREV_PORT=""
APT_UPDATED=0
DOCKER_COMPOSE_CMD="/usr/bin/docker compose"
PODMAN_COMPOSE_CMD="/usr/bin/podman-compose"
ACQUIRED_PASSPHRASE_FILE=""
LAST_BACKUP_ARCHIVE=""
VERIFIED_TAR="" VERIFIED_TAR_IS_TEMP=0
TEMP_FILES=()

cleanup_temp_files() {
  local f
  for f in "${TEMP_FILES[@]:-}"; do
    if [[ -n "$f" ]]; then rm -rf -- "$f"; fi
  done
  return 0
}
trap cleanup_temp_files EXIT
register_temp() { TEMP_FILES+=("$1"); }

usage() {
  cat <<'EOF'
ORI SIEM — instalação automática para Ubuntu Server/Debian

Uso:
  sudo ./install.sh [install|upgrade] [opções]
  sudo ./install.sh backup [--encrypt] [--keep N] [--yes]
  sudo ./install.sh verify-backup --backup-file ARQUIVO
  sudo ./install.sh restore --backup-file ARQUIVO [--yes]
  sudo ./install.sh uninstall [--purge] [--yes]
  ./install.sh healthcheck [--wait SEGUNDOS]
  ./install.sh status
  ./install.sh install --dry-run [opções]

Opções:
  --mode lab|production       Perfil de instalação (padrão: lab; upgrade preserva o instalado)
  --runtime native|docker|podman
                              Execução nativa ou em contêiner (padrão: native)
  --bind ENDEREÇO             Endereço do dashboard (padrão: 127.0.0.1)
  --port PORTA                Porta do dashboard (padrão: 8080)
  --container-image IMAGEM    Imagem do runtime docker/podman (padrão: python:3.12-slim)
  --enable-ufw                Cria regra UFW restrita à origem informada
  --ufw-source CIDR           Origem permitida no UFW, ex.: 192.168.1.0/24 (nunca 0.0.0.0/0)
  --disable-ufw               Remove a regra UFW criada anteriormente
  --acknowledge-no-tls        Confirma exposição sem TLS (use proxy reverso)
  --encrypt                   Cifra o backup (GPG simétrico AES-256) ou indica backup cifrado
  --passphrase-file ARQUIVO   Arquivo 0600 com a frase-senha (1 linha; nunca passe por argv)
  --backup-file ARQUIVO       Arquivo .tar.gz ou .tar.gz.gpg para restore/verify-backup
  --allow-missing-checksum    Restore/verify sem o sidecar .sha256 (não recomendado)
  --keep N                    No backup, mantém só os N backups mais recentes (0 = todos)
  --no-healthcheck            No restore, não executa healthcheck ao final
  --wait SEGUNDOS             Healthcheck aguarda o serviço responder até esse limite
  --root-prefix DIR           Staging/teste/chroot: escreve sob DIR, sem apt/systemd/UFW/usuário
  --purge                     No uninstall, remove dados/config/backups/usuário
  --dry-run                   Mostra ações sem alterar o host
  --yes                       Não pede confirmação interativa
  -h, --help                  Mostra esta ajuda

Backup gera sempre sidecar .sha256 (checksum SHA-256). A frase-senha pode vir de
--passphrase-file, da variável ORI_SIEM_BACKUP_PASSPHRASE ou de prompt
interativo (mínimo de 12 caracteres para backup novo).

Exemplos:
  sudo ./install.sh install --mode lab --yes
  sudo ./install.sh install --mode production --runtime docker \
    --bind 127.0.0.1 --port 8080 --yes
  sudo ./install.sh install --mode production --bind 0.0.0.0 \
    --enable-ufw --ufw-source 192.168.1.0/24 --acknowledge-no-tls --yes
  sudo ./install.sh backup --encrypt --passphrase-file /root/ori-backup.pass --keep 7 --yes
  sudo ./install.sh restore --backup-file /var/backups/ori-siem/ori-siem-manual-....tar.gz.gpg \
    --passphrase-file /root/ori-backup.pass --yes

Produção: mantenha o bind em 127.0.0.1 atrás de proxy reverso HTTPS
(Nginx/Caddy/Apache), com autenticação e TLS. O dashboard atual é estático.
EOF
}

log() { printf '[ORI SIEM] %s\n' "$*"; }
warn() { printf '[ORI SIEM] AVISO: %s\n' "$*" >&2; }
die() { printf '[ORI SIEM] ERRO: %s\n' "$*" >&2; exit 1; }
staged() { [[ -n "$ROOT_PREFIX" ]]; }

quote_command() {
  local arg
  for arg in "$@"; do printf '%q ' "$arg"; done
  printf '\n'
}

run() {
  if (( DRY_RUN )); then
    printf '[dry-run] '
    quote_command "$@"
  else
    "$@"
  fi
}

run_optional() {
  if (( DRY_RUN )); then
    printf '[dry-run] '
    quote_command "$@"
  else
    "$@" || true
  fi
}

# write_file DESTINO MODO DONO GRUPO [only-if-absent] < conteúdo
# Não altera permissões de diretório pai já existente.
write_file() {
  local destination="$1" mode="$2" owner="$3" group="$4" only_if_absent="${5:-}"
  local content
  content="$(cat)"
  if [[ "$only_if_absent" == "only-if-absent" && -e "$destination" ]]; then
    log "Preservando arquivo existente: $destination"
    return 0
  fi
  if (( DRY_RUN )); then
    log "[dry-run] escrever $destination (modo $mode, $owner:$group, ${#content} bytes)"
    return 0
  fi
  local parent
  parent="$(dirname -- "$destination")"
  [[ -d "$parent" ]] || install -d -m 0755 "$parent"
  local temporary
  temporary="$(mktemp "${destination}.tmp.XXXXXX")"
  register_temp "$temporary"
  printf '%s\n' "$content" >"$temporary"
  if staged; then
    # Staging não cria usuário/grupo do host; dono é quem executa (ou root).
    if [[ "${EUID}" -eq 0 ]]; then chown root:root "$temporary"; fi
  else
    chown "${owner}:${group}" "$temporary"
  fi
  chmod "$mode" "$temporary"
  mv -f -- "$temporary" "$destination"
}

require_root() {
  if (( ! DRY_RUN )) && ! staged && [[ "${EUID}" -ne 0 ]]; then
    die "execute com sudo/root (ou use --dry-run para revisar, --root-prefix para staging)."
  fi
}

confirm() {
  local prompt="$1"
  (( DRY_RUN || ASSUME_YES )) && return 0
  [[ -t 0 ]] || die "confirmação necessária; revise e repita com --yes."
  local answer
  read -r -p "$prompt [s/N] " answer
  [[ "$answer" =~ ^[sS]([iI][mM])?$ ]] || die "operação cancelada."
}

# ---------- validação ----------

valid_ipv4() {
  local ip="$1" octet
  local -a parts
  IFS='.' read -r -a parts <<<"$ip"
  [[ "${#parts[@]}" -eq 4 ]] || return 1
  for octet in "${parts[@]}"; do
    [[ "$octet" =~ ^(0|[1-9][0-9]{0,2})$ ]] || return 1
    (( 10#$octet <= 255 )) || return 1
  done
}

valid_ip() {
  local ip="$1"
  if command -v python3 >/dev/null 2>&1; then
    python3 -c 'import ipaddress,sys; ipaddress.ip_address(sys.argv[1])' "$ip" 2>/dev/null
  elif [[ "$ip" == *:* ]]; then
    [[ "$ip" =~ ^[0-9A-Fa-f:]+$ && "$ip" != *":::"* ]]
  else
    valid_ipv4 "$ip"
  fi
}

validate_cidr() {
  local cidr="$1" addr prefix
  [[ "$cidr" == */* ]] || die "CIDR do UFW inválido: $cidr"
  addr="${cidr%/*}" prefix="${cidr##*/}"
  [[ "$prefix" =~ ^[0-9]{1,3}$ ]] || die "CIDR do UFW inválido: $cidr"
  prefix=$((10#$prefix))
  (( prefix > 0 )) || die "CIDR do UFW não pode abrir para o mundo inteiro: $cidr"
  if command -v python3 >/dev/null 2>&1; then
    python3 -c 'import ipaddress,sys; ipaddress.ip_network(sys.argv[1], strict=False)' \
      "$cidr" 2>/dev/null || die "CIDR do UFW inválido: $cidr"
  elif [[ "$addr" == *:* ]]; then
    (( prefix <= 128 )) || die "CIDR do UFW inválido: $cidr"
    valid_ip "$addr" || die "CIDR do UFW inválido: $cidr"
  else
    (( prefix <= 32 )) || die "CIDR do UFW inválido: $cidr"
    valid_ipv4 "$addr" || die "CIDR do UFW inválido: $cidr"
  fi
}

validate_bind() {
  local bind="$1"
  [[ "$bind" != *[%/[:space:]]* && -n "$bind" ]] || die "endereço de bind inválido: $bind"
  if [[ "$bind" == "localhost" ]]; then return 0; fi
  if [[ "$bind" =~ ^[0-9.]+$ || "$bind" == *:* ]]; then
    valid_ip "$bind" || die "endereço de bind inválido: $bind"
    if command -v python3 >/dev/null 2>&1; then
      python3 -c 'import ipaddress,sys; sys.exit(1 if ipaddress.ip_address(sys.argv[1]).is_multicast else 0)' \
        "$bind" 2>/dev/null || die "bind multicast não suportado: $bind"
    fi
    return 0
  fi
  [[ "$bind" =~ ^[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?)*$ ]] || \
    die "endereço de bind inválido: $bind"
}

is_loopback_bind() {
  case "$BIND_ADDRESS" in
    localhost|::1|127.*) return 0 ;;
    *) return 1 ;;
  esac
}

finalize_paths() {
  if [[ -n "$ROOT_PREFIX" ]]; then
    [[ "$ROOT_PREFIX" == /* ]] || die "--root-prefix deve ser caminho absoluto: $ROOT_PREFIX"
    ROOT_PREFIX="${ROOT_PREFIX%/}"
    [[ -n "$ROOT_PREFIX" && "$ROOT_PREFIX" != "/" ]] || die "--root-prefix não pode ser /."
    case "$ROOT_PREFIX" in
      /etc|/usr|/var|/opt|/home|/root|/bin|/sbin|/lib|/lib64|/boot|/dev|/proc|/sys)
        die "--root-prefix não pode ser diretório de sistema: $ROOT_PREFIX" ;;
    esac
    [[ "$ROOT_PREFIX" != *$'\n'* ]] || die "--root-prefix inválido."
    if command -v realpath >/dev/null 2>&1; then
      ROOT_PREFIX="$(realpath -m -- "$ROOT_PREFIX")"
    fi
    case "$ROOT_PREFIX/" in
      "$SOURCE_DIR"/*) die "--root-prefix dentro do repositório causaria cópia recursiva; use outro diretório." ;;
    esac
    case "$SOURCE_DIR/" in
      "$ROOT_PREFIX"/*) die "repositório dentro do --root-prefix; use outro diretório de staging." ;;
    esac
  fi
  PREFIX="${ROOT_PREFIX}${FINAL_PREFIX}"
  APP_DIR="${ROOT_PREFIX}${FINAL_APP_DIR}"
  VENV_DIR="${ROOT_PREFIX}${FINAL_VENV_DIR}"
  CONFIG_DIR="${ROOT_PREFIX}${FINAL_CONFIG_DIR}"
  CONFIG_FILE="${ROOT_PREFIX}${FINAL_CONFIG_FILE}"
  DATA_DIR="${ROOT_PREFIX}${FINAL_DATA_DIR}"
  LOG_DIR="${ROOT_PREFIX}${FINAL_LOG_DIR}"
  BACKUP_DIR="${ROOT_PREFIX}${FINAL_BACKUP_DIR}"
  SYSTEMD_DIR="${ROOT_PREFIX}${FINAL_SYSTEMD_DIR}"
}

# validate_options CONTEXTO: install|backup|restore|verify|uninstall|healthcheck
validate_options() {
  local context="$1"
  [[ "$MODE" == "lab" || "$MODE" == "production" ]] || die "--mode deve ser lab ou production."
  [[ "$RUNTIME" == "native" || "$RUNTIME" == "docker" || "$RUNTIME" == "podman" ]] || \
    die "--runtime deve ser native, docker ou podman."
  [[ "$PORT" =~ ^[0-9]{4,5}$ ]] || die "--port deve estar entre 1024 e 65535."
  PORT=$((10#$PORT))
  (( PORT >= 1024 && PORT <= 65535 )) || die "--port deve estar entre 1024 e 65535."
  validate_bind "$BIND_ADDRESS"
  [[ "$CONTAINER_IMAGE" =~ ^[A-Za-z0-9][A-Za-z0-9._/:@-]*$ ]] || \
    die "imagem de contêiner inválida: $CONTAINER_IMAGE"
  if (( ENABLE_UFW )); then
    [[ -n "$UFW_SOURCE" ]] || die "--enable-ufw exige --ufw-source CIDR (não abrimos para o mundo)."
    validate_cidr "$UFW_SOURCE"
  fi
  if [[ -n "$WAIT_SECONDS" ]]; then
    [[ "$WAIT_SECONDS" =~ ^[0-9]{1,3}$ ]] && (( 10#$WAIT_SECONDS <= 600 )) || \
      die "--wait deve estar entre 0 e 600 segundos."
    WAIT_SECONDS=$((10#$WAIT_SECONDS))
  fi
  [[ "$KEEP_BACKUPS" =~ ^[0-9]{1,4}$ ]] || die "--keep deve ser número entre 0 e 1000."
  KEEP_BACKUPS=$((10#$KEEP_BACKUPS))
  (( KEEP_BACKUPS <= 1000 )) || die "--keep deve ser número entre 0 e 1000."
  if (( PURGE )) && [[ "$context" != "uninstall" ]]; then
    die "--purge só vale para uninstall."
  fi
  if [[ "$context" == "install" ]]; then
    if [[ "$MODE" == "production" ]] && ! is_loopback_bind && (( ! ACK_NO_TLS )); then
      die "produção fora de localhost exige proxy HTTPS ou --acknowledge-no-tls consciente."
    fi
    [[ -f "$SOURCE_DIR/frontend/dashboard/index.html" ]] || die "execute a partir da raiz do repositório ORI SIEM."
    [[ -d "$SOURCE_DIR/src/siem_soar" && -f "$SOURCE_DIR/install.sh" ]] || \
      die "código-fonte não encontrado em $SOURCE_DIR."
    [[ "$SOURCE_DIR" != "$APP_DIR" ]] || \
      die "não instale a partir da cópia já instalada ($APP_DIR); use um checkout."
  fi
  if [[ "$context" == "restore" || "$context" == "verify" ]]; then
    if [[ -z "$BACKUP_FILE" ]]; then
      (( DRY_RUN )) || die "--backup-file é obrigatório para $COMMAND."
    else
      [[ -f "$BACKUP_FILE" ]] || die "arquivo de backup não encontrado: $BACKUP_FILE"
    fi
  fi
  if [[ -n "$PASSPHRASE_FILE" ]]; then
    [[ -f "$PASSPHRASE_FILE" && -r "$PASSPHRASE_FILE" ]] || \
      die "arquivo de frase-senha não encontrado/ilegível: $PASSPHRASE_FILE"
    local perms
    perms="$(stat -c %a -- "$PASSPHRASE_FILE" 2>/dev/null || echo 600)"
    if (( (8#$perms & 8#077) != 0 )); then
      die "arquivo de frase-senha acessível a grupo/outros (modo $perms); faça chmod 600."
    fi
  fi
}

check_os() {
  local os_id="desconhecido" os_like="" pretty="desconhecido"
  if [[ -r /etc/os-release ]]; then
    # shellcheck disable=SC1091
    . /etc/os-release
    os_id="${ID:-desconhecido}"
    os_like="${ID_LIKE:-}"
    pretty="${PRETTY_NAME:-$os_id}"
  fi
  case " $os_id $os_like " in
    *" ubuntu "*|*" debian "*) log "Sistema detectado: $pretty" ;;
    *)
      if (( DRY_RUN )) || staged; then
        warn "sistema não suportado para instalação real ($pretty); seguindo só em dry-run/staging."
      else
        die "sistema não suportado ($pretty). Base suportada: Ubuntu Server ou Debian."
      fi
      ;;
  esac
}

apt_install() {
  local packages=("$@")
  if staged && (( ! DRY_RUN )); then
    log "[staging] apt ignorado (pacotes do host não são alterados): ${packages[*]}"
    return 0
  fi
  if (( ! APT_UPDATED )); then
    run env DEBIAN_FRONTEND=noninteractive apt-get update
    APT_UPDATED=1
  fi
  run env DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends "${packages[@]}"
}

# ---------- configuração instalada ----------

load_installed_config() {
  PREV_RUNTIME="" PREV_UFW_SOURCE="" PREV_PORT=""
  [[ -r "$CONFIG_FILE" ]] || return 0
  local key value
  while IFS='=' read -r key value || [[ -n "$key" ]]; do
    value="${value%$'\r'}"
    value="${value#\"}" value="${value%\"}"
    value="${value#\'}" value="${value%\'}"
    case "$key" in
      ORI_SIEM_MODE)
        if [[ "$value" == "lab" || "$value" == "production" ]]; then
          (( EXPLICIT_MODE )) || MODE="$value"
        fi ;;
      ORI_SIEM_RUNTIME)
        case "$value" in
          native|docker|podman)
            PREV_RUNTIME="$value"
            (( EXPLICIT_RUNTIME )) || RUNTIME="$value" ;;
        esac ;;
      ORI_SIEM_BIND) (( EXPLICIT_BIND )) || BIND_ADDRESS="$value" ;;
      ORI_SIEM_PORT)
        if [[ "$value" =~ ^[0-9]+$ ]]; then
          PREV_PORT="$value"
          (( EXPLICIT_PORT )) || PORT="$value"
        fi ;;
      ORI_SIEM_UFW_SOURCE)
        PREV_UFW_SOURCE="$value"
        if (( ! EXPLICIT_UFW )) && [[ -n "$value" ]]; then
          ENABLE_UFW=1
          UFW_SOURCE="$value"
        fi ;;
      ORI_SIEM_CONTAINER_IMAGE)
        [[ -n "$value" ]] && { (( EXPLICIT_IMAGE )) || CONTAINER_IMAGE="$value"; } ;;
    esac
  done <"$CONFIG_FILE"
}

write_configuration() {
  local ufw_value=""
  (( ENABLE_UFW )) && ufw_value="$UFW_SOURCE"
  if [[ ! -e "$CONFIG_FILE" ]] || (( DRY_RUN )); then
    write_file "$CONFIG_FILE" 0640 root "$SERVICE_GROUP" <<EOF
# ORI SIEM — configuração local. Não coloque segredos neste arquivo sem cofre/permissões.
ORI_SIEM_MODE=$MODE
ORI_SIEM_RUNTIME=$RUNTIME
ORI_SIEM_BIND=$BIND_ADDRESS
ORI_SIEM_PORT=$PORT
ORI_SIEM_CONTAINER_IMAGE=$CONTAINER_IMAGE
ORI_SIEM_UFW_SOURCE=$ufw_value
ORI_SIEM_DATA_DIR=$FINAL_DATA_DIR
ORI_SIEM_LOG_DIR=$FINAL_LOG_DIR
PYTHONPATH=$FINAL_APP_DIR/src
PYTHONDONTWRITEBYTECODE=1
EOF
    return 0
  fi

  # Upgrade idempotente: atualiza só chaves gerenciadas (ordem determinística)
  # e preserva linhas extras do administrador.
  local temporary
  temporary="$(mktemp "${CONFIG_FILE}.tmp.XXXXXX")"
  register_temp "$temporary"
  awk -v mode="$MODE" -v runtime="$RUNTIME" -v bind="$BIND_ADDRESS" -v port="$PORT" \
      -v image="$CONTAINER_IMAGE" -v ufw="$ufw_value" \
      -v data="$FINAL_DATA_DIR" -v logs="$FINAL_LOG_DIR" \
      -v pythonpath="$FINAL_APP_DIR/src" '
    BEGIN {
      n = split("ORI_SIEM_MODE ORI_SIEM_RUNTIME ORI_SIEM_BIND ORI_SIEM_PORT " \
                "ORI_SIEM_CONTAINER_IMAGE ORI_SIEM_UFW_SOURCE ORI_SIEM_DATA_DIR " \
                "ORI_SIEM_LOG_DIR PYTHONPATH PYTHONDONTWRITEBYTECODE", order, " ")
      values["ORI_SIEM_MODE"] = mode
      values["ORI_SIEM_RUNTIME"] = runtime
      values["ORI_SIEM_BIND"] = bind
      values["ORI_SIEM_PORT"] = port
      values["ORI_SIEM_CONTAINER_IMAGE"] = image
      values["ORI_SIEM_UFW_SOURCE"] = ufw
      values["ORI_SIEM_DATA_DIR"] = data
      values["ORI_SIEM_LOG_DIR"] = logs
      values["PYTHONPATH"] = pythonpath
      values["PYTHONDONTWRITEBYTECODE"] = "1"
    }
    /^[A-Za-z_][A-Za-z0-9_]*=/ {
      key = $0
      sub(/=.*/, "", key)
      if (key in values) {
        if (!(key in seen)) print key "=" values[key]
        seen[key] = 1
        next
      }
    }
    { print }
    END {
      for (i = 1; i <= n; i++) {
        key = order[i]
        if (!(key in seen)) print key "=" values[key]
      }
    }
  ' "$CONFIG_FILE" >"$temporary"
  if staged; then
    [[ "${EUID}" -eq 0 ]] && chown root:root "$temporary"
  else
    chown root:"$SERVICE_GROUP" "$temporary"
  fi
  chmod 0640 "$temporary"
  mv -f -- "$temporary" "$CONFIG_FILE"
  log "Configuração atualizada preservando linhas não gerenciadas: $CONFIG_FILE"
}

# ---------- identidade, diretórios, aplicação ----------

ensure_identity_and_directories() {
  if (( DRY_RUN )); then
    log "[dry-run] garantir grupo/usuário de sistema $SERVICE_GROUP/$SERVICE_USER (sem login)"
  elif staged; then
    log "[staging] usuário/grupo do host não são criados; arquivos ficam com o dono atual."
  else
    getent group "$SERVICE_GROUP" >/dev/null || groupadd --system "$SERVICE_GROUP"
    if ! id "$SERVICE_USER" >/dev/null 2>&1; then
      useradd --system --gid "$SERVICE_GROUP" --home-dir "$FINAL_DATA_DIR" \
        --shell /usr/sbin/nologin "$SERVICE_USER"
    else
      local shell uid
      shell="$(getent passwd "$SERVICE_USER" | cut -d: -f7)"
      uid="$(id -u "$SERVICE_USER")"
      [[ "$uid" -ne 0 ]] || die "usuário $SERVICE_USER existe com UID 0; corrija antes de instalar."
      case "$shell" in
        */nologin|*/false) ;;
        *) warn "usuário $SERVICE_USER já existe com shell de login ($shell); não alterado." ;;
      esac
    fi
  fi

  if staged && (( ! DRY_RUN )); then
    install -d -m 0750 "$PREFIX" "$APP_DIR" "$CONFIG_DIR" "$DATA_DIR" "$LOG_DIR"
    install -d -m 0700 "$BACKUP_DIR"
  else
    run install -d -o root -g "$SERVICE_GROUP" -m 0750 "$PREFIX" "$APP_DIR"
    run install -d -o root -g "$SERVICE_GROUP" -m 0750 "$CONFIG_DIR"
    run install -d -o "$SERVICE_USER" -g "$SERVICE_GROUP" -m 0750 "$DATA_DIR" "$LOG_DIR"
    run install -d -o root -g root -m 0700 "$BACKUP_DIR"
  fi
}

sync_application() {
  log "Sincronizando aplicação para $APP_DIR (config/dados preservados fora da árvore do app)."
  # Nunca copiar segredos de um checkout para a árvore instalada.
  run rsync -a --delete \
    --exclude '.git/' --exclude '__pycache__/' --exclude '*.pyc' \
    --exclude 'saida-soar/' --exclude '.venv/' --exclude 'build/' \
    --exclude 'dist/' --exclude '*.egg-info/' --exclude '.pytest_cache/' \
    --exclude '.mypy_cache/' --exclude '.ruff_cache/' --exclude 'htmlcov/' \
    --exclude '.env' --exclude '.env.*' --exclude '*.pem' --exclude '*.key' \
    --exclude 'id_rsa*' --exclude 'id_ed25519*' --exclude 'credentials*' \
    "$SOURCE_DIR/" "$APP_DIR/"
  if (( ! DRY_RUN )); then
    if ! staged; then
      chown -R root:"$SERVICE_GROUP" "$APP_DIR"
    fi
    find "$APP_DIR" -type d -exec chmod 00750 {} +
    find "$APP_DIR" -type f -exec chmod 00640 {} +
    find "$APP_DIR" -type f -name '*.sh' -exec chmod 00750 {} +
    local version="desconhecida"
    if git -C "$SOURCE_DIR" rev-parse --short HEAD >/dev/null 2>&1; then
      version="$(git -C "$SOURCE_DIR" rev-parse --short HEAD)"
    elif [[ -f "$SOURCE_DIR/pyproject.toml" ]]; then
      version="$(awk -F'"' '/^version[[:space:]]*=/{print $2; exit}' "$SOURCE_DIR/pyproject.toml")"
      [[ -n "$version" ]] || version="desconhecida"
    fi
    printf '%s\n' "$version" >"$PREFIX/VERSION"
    if ! staged; then chown root:"$SERVICE_GROUP" "$PREFIX/VERSION"; fi
    chmod 0640 "$PREFIX/VERSION"
  fi
}

prepare_native() {
  apt_install python3 python3-venv python3-yaml rsync curl ca-certificates
  if [[ ! -x "$VENV_DIR/bin/python" ]]; then
    run python3 -m venv --system-site-packages "$VENV_DIR"
  else
    log "Ambiente virtual já existe: $VENV_DIR"
  fi
  # PyYAML é a única dependência externa do núcleo (regras/playbooks YAML).
  # Venvs criados antes desta correção podem não enxergá-la: instala do
  # requirements.txt do repositório nesse caso (sem rede em staging).
  if (( ! DRY_RUN )) && [[ -x "$VENV_DIR/bin/python" ]] && \
     ! "$VENV_DIR/bin/python" -c 'import yaml' >/dev/null 2>&1; then
    if staged; then
      warn "[staging] PyYAML ausente no venv e pip não é executado em staging."
    else
      run "$VENV_DIR/bin/python" -m pip install -r "$SOURCE_DIR/requirements.txt"
    fi
  fi
  if (( ! DRY_RUN )) && ! staged && [[ -d "$VENV_DIR" ]]; then
    chown -R root:"$SERVICE_GROUP" "$VENV_DIR"
    chmod 0750 "$VENV_DIR"
  fi
}

detect_compose_cmds() {
  if command -v docker >/dev/null 2>&1 && docker compose version >/dev/null 2>&1; then
    DOCKER_COMPOSE_CMD="/usr/bin/docker compose"
  elif command -v docker-compose >/dev/null 2>&1; then
    DOCKER_COMPOSE_CMD="$(command -v docker-compose)"
  fi
  if command -v podman-compose >/dev/null 2>&1; then
    PODMAN_COMPOSE_CMD="$(command -v podman-compose)"
  fi
}

prepare_container_packages() {
  apt_install rsync curl ca-certificates
  if [[ "$RUNTIME" == "docker" ]]; then
    apt_install docker.io docker-compose-v2
    if (( ! DRY_RUN )) && ! staged; then
      # Debian antigo pode só ter o docker-compose v1 (binário separado).
      detect_compose_cmds
      if ! docker compose version >/dev/null 2>&1 && \
         ! command -v docker-compose >/dev/null 2>&1 && \
         apt-cache show docker-compose >/dev/null 2>&1; then
        apt_install docker-compose
        detect_compose_cmds
      fi
      run systemctl enable --now docker.service
    elif (( DRY_RUN )); then
      run systemctl enable --now docker.service
    fi
  else
    apt_install podman podman-compose
    (( DRY_RUN )) || detect_compose_cmds
  fi
}

compose_bind() {
  if [[ "$BIND_ADDRESS" == *:* && "$BIND_ADDRESS" != \[*\] ]]; then
    printf '[%s]' "$BIND_ADDRESS"
  else
    printf '%s' "$BIND_ADDRESS"
  fi
}

write_compose_file() {
  local container_uid="65534" container_gid="65534"
  if (( ! DRY_RUN )) && ! staged && id "$SERVICE_USER" >/dev/null 2>&1; then
    container_uid="$(id -u "$SERVICE_USER")"
    container_gid="$(id -g "$SERVICE_USER")"
  fi
  # systemd gerencia o ciclo de vida: restart do Compose fica desligado.
  write_file "$PREFIX/compose.yml" 0640 root "$SERVICE_GROUP" <<EOF
services:
  ori-siem:
    image: $CONTAINER_IMAGE
    working_dir: /app
    user: "$container_uid:$container_gid"
    read_only: true
    tmpfs:
      - /tmp
    cap_drop:
      - ALL
    security_opt:
      - no-new-privileges:true
    environment:
      PYTHONDONTWRITEBYTECODE: "1"
    volumes:
      - $FINAL_APP_DIR:/app:ro
      - $FINAL_DATA_DIR:/data
      - $FINAL_LOG_DIR:/logs
    ports:
      - "$(compose_bind):$PORT:8080"
    command:
      - python3
      - -m
      - http.server
      - "8080"
      - --bind
      - 0.0.0.0
      - --directory
      - /app/frontend/dashboard
    healthcheck:
      test: ["CMD", "python3", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8080/', timeout=3)"]
      interval: 30s
      timeout: 5s
      retries: 3
    restart: "no"
EOF
}

write_systemd_units() {
  local exec_start exec_stop="" unit_user="$SERVICE_USER" unit_group="$SERVICE_GROUP"
  local protect_system="strict" private_devices="true" capability_bounding_set=""
  local extra_hardening=""
  if [[ "$RUNTIME" == "native" ]]; then
    exec_start="$FINAL_VENV_DIR/bin/python -m http.server \${ORI_SIEM_PORT} --bind \${ORI_SIEM_BIND} --directory $FINAL_APP_DIR/frontend/dashboard"
    extra_hardening=$'ProtectHostname=true\nProtectClock=true\nProtectKernelLogs=true\nRemoveIPC=true\nRestrictRealtime=true\nRestrictNamespaces=true\nMemoryDenyWriteExecute=true\nSystemCallArchitectures=native'
  elif [[ "$RUNTIME" == "docker" ]]; then
    # O cliente Docker precisa do socket do daemon; o contêiner em si roda como ori-siem/nobody.
    unit_user="root"; unit_group="root"; protect_system="full"; private_devices="false"
    capability_bounding_set="CAP_DAC_OVERRIDE CAP_FOWNER CAP_SETUID CAP_SETGID"
    exec_start="$DOCKER_COMPOSE_CMD -f $FINAL_PREFIX/compose.yml up"
    exec_stop="$DOCKER_COMPOSE_CMD -f $FINAL_PREFIX/compose.yml down"
  else
    unit_user="root"; unit_group="root"; protect_system="full"; private_devices="false"
    capability_bounding_set="CAP_DAC_OVERRIDE CAP_FOWNER CAP_SETUID CAP_SETGID CAP_SYS_ADMIN"
    exec_start="$PODMAN_COMPOSE_CMD -f $FINAL_PREFIX/compose.yml up"
    exec_stop="$PODMAN_COMPOSE_CMD -f $FINAL_PREFIX/compose.yml down"
  fi

  write_file "$SYSTEMD_DIR/$SERVICE_NAME" 0644 root root <<EOF
[Unit]
Description=ORI SIEM dashboard ($MODE/$RUNTIME)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=$unit_user
Group=$unit_group
WorkingDirectory=$FINAL_APP_DIR
EnvironmentFile=$FINAL_CONFIG_FILE
ExecStart=$exec_start
${exec_stop:+ExecStop=$exec_stop}
Restart=on-failure
RestartSec=5s
TimeoutStopSec=30s
UMask=0027
NoNewPrivileges=true
PrivateTmp=true
PrivateDevices=$private_devices
ProtectHome=true
ProtectSystem=$protect_system
ProtectKernelTunables=true
ProtectKernelModules=true
ProtectControlGroups=true
RestrictSUIDSGID=true
LockPersonality=true
CapabilityBoundingSet=$capability_bounding_set
ReadWritePaths=$FINAL_DATA_DIR $FINAL_LOG_DIR
$extra_hardening

[Install]
WantedBy=multi-user.target
EOF

  write_file "$SYSTEMD_DIR/$HEALTH_SERVICE_NAME" 0644 root root <<EOF
[Unit]
Description=ORI SIEM healthcheck
After=$SERVICE_NAME

[Service]
Type=oneshot
User=$SERVICE_USER
Group=$SERVICE_GROUP
EnvironmentFile=$FINAL_CONFIG_FILE
ExecStart=$FINAL_APP_DIR/install.sh healthcheck
NoNewPrivileges=true
PrivateTmp=true
ProtectHome=true
ProtectSystem=strict
ProtectHostname=true
ProtectClock=true
ProtectKernelLogs=true
RemoveIPC=true
RestrictRealtime=true
CapabilityBoundingSet=
EOF

  write_file "$SYSTEMD_DIR/$HEALTH_TIMER_NAME" 0644 root root <<EOF
[Unit]
Description=Executar healthcheck do ORI SIEM periodicamente

[Timer]
OnBootSec=2min
OnUnitActiveSec=5min
RandomizedDelaySec=30s
Persistent=true
Unit=$HEALTH_SERVICE_NAME

[Install]
WantedBy=timers.target
EOF
}

configure_ufw() {
  # Remove regra anterior se origem/porta mudaram ou UFW foi desativado.
  if [[ -n "$PREV_UFW_SOURCE" && -n "$PREV_PORT" ]]; then
    if (( ! ENABLE_UFW )) || [[ "$PREV_UFW_SOURCE" != "$UFW_SOURCE" || "$PREV_PORT" != "$PORT" ]]; then
      if staged && (( ! DRY_RUN )); then
        log "[staging] regra UFW anterior ($PREV_UFW_SOURCE -> $PREV_PORT/tcp) não é alterada no host."
      else
        log "UFW: removendo regra anterior $PREV_UFW_SOURCE -> $PREV_PORT/tcp."
        run_optional ufw delete allow from "$PREV_UFW_SOURCE" to any port "$PREV_PORT" proto tcp
      fi
    fi
  fi
  (( ENABLE_UFW )) || return 0
  if staged && (( ! DRY_RUN )); then
    log "[staging] UFW do host não é alterado; regra planejada: $UFW_SOURCE -> $PORT/tcp."
    return 0
  fi
  apt_install ufw
  log "UFW: permitindo $UFW_SOURCE -> $PORT/tcp (regra idempotente; UFW não é ativado automaticamente)."
  run ufw allow from "$UFW_SOURCE" to any port "$PORT" proto tcp comment 'ORI SIEM dashboard'
  warn "Confira 'sudo ufw status' e ative o UFW conscientemente se ainda não estiver ativo."
}

enable_services() {
  if staged && (( ! DRY_RUN )); then
    log "[staging] systemd do host não é alterado; units escritas em $SYSTEMD_DIR."
    return 0
  fi
  run systemctl daemon-reload
  run systemctl enable "$SERVICE_NAME" "$HEALTH_TIMER_NAME"
  run systemctl restart "$SERVICE_NAME"
  run systemctl restart "$HEALTH_TIMER_NAME"
}

stop_old_container_runtime() {
  # Troca de runtime: derruba o contêiner antigo para não segurar a porta
  # nem mascarar o healthcheck do serviço novo.
  [[ -n "$PREV_RUNTIME" && "$PREV_RUNTIME" != "$RUNTIME" ]] || return 0
  [[ -f "$PREFIX/compose.yml" ]] || return 0
  detect_compose_cmds
  if staged && (( ! DRY_RUN )); then
    log "[staging] runtime anterior $PREV_RUNTIME: contêiner do host não é derrubado."
    return 0
  fi
  log "Runtime anterior $PREV_RUNTIME detectado; derrubando contêiner antigo."
  if [[ "$PREV_RUNTIME" == "docker" ]]; then
    # shellcheck disable=SC2086
    run_optional $DOCKER_COMPOSE_CMD -f "$PREFIX/compose.yml" down
  elif [[ "$PREV_RUNTIME" == "podman" ]]; then
    run_optional "$PODMAN_COMPOSE_CMD" -f "$PREFIX/compose.yml" down
  fi
}

# ---------- backup / checksum / cifra / restore ----------

acquire_passphrase() {
  # $1=1 exige confirmação e força mínima (backup novo); $1=0 só obtém (restore).
  local for_new_backup="${1:-0}"
  if [[ -n "$ACQUIRED_PASSPHRASE_FILE" ]]; then return 0; fi
  if [[ -n "$PASSPHRASE_FILE" ]]; then
    ACQUIRED_PASSPHRASE_FILE="$PASSPHRASE_FILE"
  elif [[ -n "${ORI_SIEM_BACKUP_PASSPHRASE:-}" ]]; then
    local tmp
    tmp="$(mktemp "${TMPDIR:-/tmp}/ori-siem-pass.XXXXXX")"
    register_temp "$tmp"
    chmod 0600 "$tmp"
    printf '%s\n' "$ORI_SIEM_BACKUP_PASSPHRASE" >"$tmp"
    ACQUIRED_PASSPHRASE_FILE="$tmp"
  elif [[ -t 0 ]]; then
    local pass1 pass2 tmp
    read -r -s -p "Frase-senha do backup: " pass1; printf '\n' >&2
    if (( for_new_backup )); then
      read -r -s -p "Repita a frase-senha: " pass2; printf '\n' >&2
      [[ "$pass1" == "$pass2" ]] || die "frases-senha não conferem."
    fi
    tmp="$(mktemp "${TMPDIR:-/tmp}/ori-siem-pass.XXXXXX")"
    register_temp "$tmp"
    chmod 0600 "$tmp"
    printf '%s\n' "$pass1" >"$tmp"
    ACQUIRED_PASSPHRASE_FILE="$tmp"
  else
    die "backup cifrado exige --passphrase-file, ORI_SIEM_BACKUP_PASSPHRASE ou terminal interativo."
  fi
  if (( for_new_backup )); then
    local length
    length="$(head -n 1 -- "$ACQUIRED_PASSPHRASE_FILE" | wc -c)"
    length=$((length - 1))
    (( length >= 12 )) || die "frase-senha curta demais (mínimo de 12 caracteres)."
  fi
}

ensure_gnupg() {
  command -v gpg >/dev/null 2>&1 && return 0
  if staged; then
    die "gpg não encontrado; instale gnupg no host para backup/restore cifrado."
  fi
  apt_install gnupg
  command -v gpg >/dev/null 2>&1 || die "gpg não encontrado após instalar gnupg."
}

write_checksum_sidecar() {
  local archive="$1" dir base
  dir="$(dirname -- "$archive")"
  base="$(basename -- "$archive")"
  (cd "$dir" && sha256sum -- "$base" >"${base}.sha256.tmp")
  chmod 0600 "${archive}.sha256.tmp"
  mv -f -- "${archive}.sha256.tmp" "${archive}.sha256"
}

prune_old_backups() {
  (( KEEP_BACKUPS > 0 )) || return 0
  local -a entries=()
  local line path count=0
  while IFS= read -r line; do
    entries+=("${line#* }")
  done < <(find "$BACKUP_DIR" -maxdepth 1 -type f \
             \( -name 'ori-siem-*.tar.gz' -o -name 'ori-siem-*.tar.gz.gpg' \) \
             -printf '%T@ %p\n' 2>/dev/null | sort -rn)
  for path in "${entries[@]:-}"; do
    [[ -n "$path" ]] || continue
    count=$((count + 1))
    if (( count > KEEP_BACKUPS )); then
      log "Retenção (--keep $KEEP_BACKUPS): removendo backup antigo $path"
      rm -f -- "$path" "${path}.sha256"
    fi
  done
}

backup_installation() {
  local label="${1:-manual}" timestamp archive
  timestamp="$(date -u +%Y%m%dT%H%M%SZ)"
  if (( ENCRYPT )); then
    archive="$BACKUP_DIR/ori-siem-${label}-${timestamp}.tar.gz.gpg"
  else
    archive="$BACKUP_DIR/ori-siem-${label}-${timestamp}.tar.gz"
  fi
  if (( DRY_RUN )); then
    log "[dry-run] criar backup $archive (app, compose, config, dados, logs e units; sem venv; checksum SHA-256$([[ $ENCRYPT -eq 1 ]] && echo '; cifrado AES-256 via GPG'))"
    return 0
  fi
  [[ -d "$APP_DIR" ]] || die "ORI SIEM ainda não instalado em $APP_DIR."
  install -d -m 0700 "$BACKUP_DIR"
  if ! staged; then chown root:root "$BACKUP_DIR"; chmod 0700 "$BACKUP_DIR"; fi
  # Evita sobrescrever backup do mesmo segundo.
  local suffix=1 candidate="$archive"
  while [[ -e "$candidate" ]]; do
    candidate="${archive%.tar.gz*}-${suffix}.tar.gz$([[ $ENCRYPT -eq 1 ]] && echo .gpg)"
    suffix=$((suffix + 1))
  done
  archive="$candidate"

  local base="${ROOT_PREFIX:-/}"
  local -a paths=()
  local rel
  for rel in "opt/ori-siem/app" "opt/ori-siem/compose.yml" "opt/ori-siem/VERSION" \
             "etc/ori-siem" "var/lib/ori-siem" "var/log/ori-siem" \
             "etc/systemd/system/$SERVICE_NAME" \
             "etc/systemd/system/$HEALTH_SERVICE_NAME" \
             "etc/systemd/system/$HEALTH_TIMER_NAME"; do
    [[ -e "${ROOT_PREFIX}/${rel}" ]] && paths+=("$rel")
  done
  [[ "${#paths[@]}" -gt 0 ]] || die "nada para fazer backup em $base."

  local manifest_dir
  manifest_dir="$(mktemp -d "${BACKUP_DIR}/.manifest.XXXXXX")"
  register_temp "$manifest_dir"
  {
    printf 'format_version=1\n'
    printf 'created_utc=%s\n' "$timestamp"
    printf 'label=%s\n' "$label"
    printf 'mode=%s\n' "$MODE"
    printf 'runtime=%s\n' "$RUNTIME"
    printf 'bind=%s\n' "$BIND_ADDRESS"
    printf 'port=%s\n' "$PORT"
    printf 'encrypted=%s\n' "$ENCRYPT"
    printf 'version=%s\n' "$(cat "$PREFIX/VERSION" 2>/dev/null || echo desconhecida)"
  } >"$manifest_dir/ori-siem-backup-manifest.txt"
  chmod 0600 "$manifest_dir/ori-siem-backup-manifest.txt"

  local tmp_tar
  tmp_tar="$(mktemp "${BACKUP_DIR}/.backup.XXXXXX.tar.gz")"
  register_temp "$tmp_tar"
  chmod 0600 "$tmp_tar"
  tar --sort=name -czf "$tmp_tar" -C "$base" "${paths[@]}" \
      -C "$manifest_dir" ori-siem-backup-manifest.txt

  if (( ENCRYPT )); then
    ensure_gnupg
    acquire_passphrase 1
    local tmp_enc
    tmp_enc="$(mktemp "${BACKUP_DIR}/.backup.XXXXXX.gpg")"
    register_temp "$tmp_enc"
    chmod 0600 "$tmp_enc"
    gpg --batch --yes --pinentry-mode loopback \
        --passphrase-fd 3 \
        --symmetric --cipher-algo AES256 \
        --s2k-mode 3 --s2k-digest-algo SHA512 --s2k-count 65011712 \
        --compress-algo none \
        -o "$tmp_enc" "$tmp_tar" 3<"$ACQUIRED_PASSPHRASE_FILE"
    mv -f -- "$tmp_enc" "$archive"
  else
    mv -f -- "$tmp_tar" "$archive"
  fi
  chmod 0600 "$archive"
  write_checksum_sidecar "$archive"
  LAST_BACKUP_ARCHIVE="$archive"
  log "Backup criado: $archive"
  log "Checksum SHA-256: ${archive}.sha256"
  if (( ENCRYPT )); then
    log "Backup cifrado (AES-256/GPG). Guarde a frase-senha fora do servidor."
  else
    warn "backup sem cifra contém configuração/dados; copie para fora do servidor e considere --encrypt."
  fi
  prune_old_backups
}

verify_checksum() {
  local file="$1" sidecar="${1}.sha256"
  if [[ ! -f "$sidecar" ]]; then
    if (( ALLOW_MISSING_CHECKSUM )); then
      warn "sidecar de checksum ausente ($sidecar); seguindo por --allow-missing-checksum."
      return 0
    fi
    die "sidecar de checksum ausente: $sidecar (use --allow-missing-checksum só se confiar na origem)."
  fi
  local expected recorded_name actual
  read -r expected recorded_name <"$sidecar" || die "sidecar de checksum ilegível: $sidecar"
  recorded_name="${recorded_name#\*}"
  [[ "$expected" =~ ^[0-9a-fA-F]{64}$ ]] || die "checksum inválido no sidecar: $sidecar"
  [[ "$(basename -- "$recorded_name")" == "$(basename -- "$file")" ]] || \
    die "sidecar pertence a outro arquivo ($recorded_name != $(basename -- "$file"))."
  actual="$(sha256sum -- "$file" | awk '{print $1}')"
  [[ "${actual,,}" == "${expected,,}" ]] || \
    die "checksum SHA-256 não confere para $file (arquivo corrompido ou adulterado)."
  log "Checksum SHA-256 confere: $(basename -- "$file")"
}

validate_tar_entries() {
  local tar_file="$1"
  if command -v python3 >/dev/null 2>&1; then
    python3 - "$tar_file" <<'PY'
import sys
import tarfile

allowed_prefixes = (
    "opt/ori-siem/app/",
    "etc/ori-siem/",
    "var/lib/ori-siem/",
    "var/log/ori-siem/",
)
allowed_exact = {
    "opt/ori-siem/app",
    "opt/ori-siem/compose.yml",
    "opt/ori-siem/VERSION",
    "etc/ori-siem",
    "var/lib/ori-siem",
    "var/log/ori-siem",
    "etc/systemd/system/ori-siem.service",
    "etc/systemd/system/ori-siem-healthcheck.service",
    "etc/systemd/system/ori-siem-healthcheck.timer",
    "ori-siem-backup-manifest.txt",
}
required = "opt/ori-siem/app/frontend/dashboard/index.html"
seen = set()
total = 0
try:
    with tarfile.open(sys.argv[1], "r:gz") as tar:
        members = tar.getmembers()
except Exception as exc:  # arquivo ilegível/corrompido
    print(f"arquivo de backup ilegível: {exc}", file=sys.stderr)
    raise SystemExit(1)
if len(members) > 1_000_000:
    print("backup com itens demais", file=sys.stderr)
    raise SystemExit(1)
for member in members:
    name = member.name
    if name.startswith("./"):
        name = name[2:]
    name = name.rstrip("/") if name not in allowed_exact else name
    if (
        not name
        or name.startswith("/")
        or ".." in name.split("/")
        or "\n" in name
        or "\\" in name
    ):
        print(f"entrada insegura no backup: {member.name!r}", file=sys.stderr)
        raise SystemExit(1)
    if name not in allowed_exact and not name.startswith(allowed_prefixes):
        print(f"entrada fora das árvores do ORI SIEM: {name}", file=sys.stderr)
        raise SystemExit(1)
    if member.issym() or member.islnk():
        print(f"links não são aceitos em backup: {name}", file=sys.stderr)
        raise SystemExit(1)
    if not (member.isfile() or member.isdir()):
        print(f"tipo de entrada não aceito em backup: {name}", file=sys.stderr)
        raise SystemExit(1)
    if member.mode & 0o6000:
        print(f"entrada com setuid/setgid recusada: {name}", file=sys.stderr)
        raise SystemExit(1)
    total += max(member.size, 0)
    if total > 20 * 1024**3:
        print("backup grande demais (limite de 20 GiB descompactado)", file=sys.stderr)
        raise SystemExit(1)
    seen.add(name)
if required not in seen:
    print(f"backup sem {required}; não parece backup do ORI SIEM", file=sys.stderr)
    raise SystemExit(1)
PY
  else
    warn "python3 ausente: validação de entradas do backup limitada a nomes."
    local entry
    while IFS= read -r entry; do
      case "$entry" in
        /*|*../*|../*|*..) die "entrada insegura no backup: $entry" ;;
        opt/ori-siem/app/*|opt/ori-siem/compose.yml|opt/ori-siem/VERSION|\
        etc/ori-siem/*|var/lib/ori-siem/*|var/log/ori-siem/*|\
        etc/systemd/system/ori-siem.service|\
        etc/systemd/system/ori-siem-healthcheck.service|\
        etc/systemd/system/ori-siem-healthcheck.timer|\
        ori-siem-backup-manifest.txt) ;;
        *) die "entrada fora das árvores do ORI SIEM: $entry" ;;
      esac
    done < <(tar -tzf "$tar_file")
  fi
}

# Verifica checksum, decifra se preciso e valida entradas.
# Resultado em VERIFIED_TAR (temporário se decifrado; não apagar o original).
verify_backup_file() {
  local file="$1"
  [[ -f "$file" ]] || die "arquivo de backup não encontrado: $file"
  local perms
  perms="$(stat -c %a -- "$file" 2>/dev/null || echo 600)"
  if (( (8#$perms & 8#004) != 0 )); then
    warn "arquivo de backup legível por qualquer usuário (modo $perms): $file"
  fi
  verify_checksum "$file"
  VERIFIED_TAR="$file"
  VERIFIED_TAR_IS_TEMP=0
  if [[ "$file" == *.gpg ]] || (( ENCRYPT )); then
    ensure_gnupg
    acquire_passphrase 0
    local tmp_plain
    tmp_plain="$(mktemp "${TMPDIR:-/tmp}/ori-siem-restore.XXXXXX.tar.gz")"
    register_temp "$tmp_plain"
    chmod 0600 "$tmp_plain"
    if ! gpg --batch --yes --pinentry-mode loopback \
         --passphrase-fd 3 -d -o "$tmp_plain" "$file" \
         3<"$ACQUIRED_PASSPHRASE_FILE" 2>/dev/null; then
      die "falha ao decifrar o backup (frase-senha incorreta ou arquivo corrompido)."
    fi
    VERIFIED_TAR="$tmp_plain"
    VERIFIED_TAR_IS_TEMP=1
    log "Backup decifrado em arquivo temporário 0600 para validação/restore."
  fi
  validate_tar_entries "$VERIFIED_TAR" || die "conteúdo do backup recusado na validação."
  log "Conteúdo do backup validado (somente árvores do ORI SIEM, sem links/setuid)."
  if tar -tzf "$VERIFIED_TAR" | grep -qx 'ori-siem-backup-manifest.txt'; then
    log "Manifesto do backup:"
    tar -xzOf "$VERIFIED_TAR" ori-siem-backup-manifest.txt | head -n 20 | sed 's/^/  /'
  fi
}

fix_restored_permissions() {
  ensure_identity_and_directories
  if [[ -d "$APP_DIR" ]]; then
    find "$APP_DIR" -type d -exec chmod 00750 {} +
    find "$APP_DIR" -type f -exec chmod 00640 {} +
    find "$APP_DIR" -type f -name '*.sh' -exec chmod 00750 {} +
  fi
  [[ -f "$CONFIG_FILE" ]] && chmod 0640 "$CONFIG_FILE"
  [[ -f "$PREFIX/compose.yml" ]] && chmod 0640 "$PREFIX/compose.yml"
  local unit
  for unit in "$SERVICE_NAME" "$HEALTH_SERVICE_NAME" "$HEALTH_TIMER_NAME"; do
    [[ -f "$SYSTEMD_DIR/$unit" ]] && chmod 0644 "$SYSTEMD_DIR/$unit"
  done
  chmod 0750 "$DATA_DIR" "$LOG_DIR" 2>/dev/null || true
  chmod 0700 "$BACKUP_DIR" 2>/dev/null || true
  if ! staged; then
    chown -R root:"$SERVICE_GROUP" "$PREFIX" "$CONFIG_DIR" 2>/dev/null || true
    chown -R "$SERVICE_USER":"$SERVICE_GROUP" "$DATA_DIR" "$LOG_DIR"
    chown root:root "$BACKUP_DIR"
    for unit in "$SERVICE_NAME" "$HEALTH_SERVICE_NAME" "$HEALTH_TIMER_NAME"; do
      [[ -f "$SYSTEMD_DIR/$unit" ]] && chown root:root "$SYSTEMD_DIR/$unit"
    done
  fi
}

restore_installation() {
  validate_options restore
  require_root
  if (( DRY_RUN )); then
    if [[ -n "$BACKUP_FILE" ]]; then
      verify_backup_file "$BACKUP_FILE"
    fi
    log "[dry-run] restore extrairia somente app/config/dados/logs/units para ${ROOT_PREFIX:-/}, com backup pré-restore, parada do serviço, correção de permissões, daemon-reload e healthcheck."
    return 0
  fi
  confirm "Restaurar ORI SIEM de $BACKUP_FILE sobrescrevendo app/config/dados/logs atuais?"
  verify_backup_file "$BACKUP_FILE"

  if [[ -d "$APP_DIR" ]]; then
    log "Criando backup pré-restore da instalação atual."
    load_installed_config
    backup_installation "pre-restore"
    log "Backup pré-restore: $LAST_BACKUP_ARCHIVE"
  fi

  if ! staged; then
    run_optional systemctl stop "$HEALTH_TIMER_NAME" "$SERVICE_NAME"
    detect_compose_cmds
    if [[ -f "$PREFIX/compose.yml" ]]; then
      if [[ "$RUNTIME" == "docker" ]]; then
        # shellcheck disable=SC2086
        run_optional $DOCKER_COMPOSE_CMD -f "$PREFIX/compose.yml" down
      elif [[ "$RUNTIME" == "podman" ]]; then
        run_optional "$PODMAN_COMPOSE_CMD" -f "$PREFIX/compose.yml" down
      fi
    fi
  else
    log "[staging] serviço/contêiner do host não são parados."
  fi

  local base="${ROOT_PREFIX:-/}"
  install -d -m 0755 "$base"
  log "Extraindo backup validado para $base (manifesto não é instalado)."
  if [[ "${EUID}" -eq 0 ]] && ! staged; then
    tar -xzpf "$VERIFIED_TAR" -C "$base" \
        --exclude='ori-siem-backup-manifest.txt' --same-owner
  else
    tar -xzpf "$VERIFIED_TAR" -C "$base" \
        --exclude='ori-siem-backup-manifest.txt'
  fi

  # Configuração restaurada passa a mandar (flags de restore não a sobrescrevem).
  EXPLICIT_MODE=0 EXPLICIT_RUNTIME=0 EXPLICIT_BIND=0 EXPLICIT_PORT=0
  EXPLICIT_UFW=0 EXPLICIT_IMAGE=0 ENABLE_UFW=0 UFW_SOURCE=""
  load_installed_config
  validate_options healthcheck
  fix_restored_permissions

  # Peças que backup antigo pode não ter: recria sem sobrescrever customizações.
  if [[ ! -f "$CONFIG_FILE" ]]; then write_configuration; fi
  if [[ "$RUNTIME" != "native" && ! -f "$PREFIX/compose.yml" ]]; then
    write_compose_file
  fi
  if [[ ! -f "$SYSTEMD_DIR/$SERVICE_NAME" ]]; then
    write_systemd_units
  fi
  if [[ "$RUNTIME" == "native" && ! -x "$VENV_DIR/bin/python" ]]; then
    log "Venv ausente (não entra no backup); recriando."
    prepare_native
  fi

  enable_services
  if (( NO_HEALTHCHECK )); then
    log "Restore concluído sem healthcheck (--no-healthcheck)."
  elif healthcheck_with_wait; then
    log "Restore concluído e healthcheck OK."
  else
    die "restore extraído, mas healthcheck falhou; veja journalctl -u $SERVICE_NAME -n 100 e o backup pré-restore."
  fi
}

# ---------- install / upgrade ----------

install_or_upgrade() {
  # Upgrade/reinstalação preservam mode/runtime/bind/porta/UFW instalados;
  # opções explícitas na linha de comando vencem.
  load_installed_config
  validate_options install
  check_os
  require_root
  confirm "Instalar/atualizar ORI SIEM ($MODE/$RUNTIME, $BIND_ADDRESS:$PORT)?"

  if [[ -d "$APP_DIR" && -f "$CONFIG_FILE" ]]; then
    log "Instalação existente detectada; fazendo backup antes da atualização."
    backup_installation "pre-upgrade"
  fi

  # Identidade/diretórios ANTES do venv: prepare_native faz chown para o
  # grupo de serviço, que precisa já existir numa instalação nova.
  ensure_identity_and_directories
  stop_old_container_runtime
  if [[ "$RUNTIME" == "native" ]]; then
    prepare_native
  else
    prepare_container_packages
  fi
  sync_application
  write_configuration
  if [[ "$RUNTIME" != "native" ]]; then
    write_compose_file
  elif [[ -f "$PREFIX/compose.yml" ]]; then
    log "Removendo compose.yml obsoleto (runtime nativo)."
    run rm -f "$PREFIX/compose.yml"
  fi
  write_systemd_units
  configure_ufw
  enable_services

  if (( DRY_RUN )); then
    log "[dry-run] instalação simulada; nenhum arquivo/serviço foi alterado."
  elif healthcheck_with_wait; then
    log "ORI SIEM instalado. Dashboard: http://$(compose_bind):$PORT/"
    log "Produção: publique somente atrás de proxy reverso HTTPS com autenticação."
  else
    die "instalação concluída, mas healthcheck falhou; veja: journalctl -u $SERVICE_NAME -n 100"
  fi
}

# ---------- healthcheck / status ----------

http_check() {
  local host="$1" port="$2" url
  if [[ "$host" == *:* ]]; then
    url="http://[$host]:$port/"
  else
    url="http://$host:$port/"
  fi
  if command -v curl >/dev/null 2>&1; then
    curl -fsS --max-time 5 -o /dev/null "$url"
  elif command -v python3 >/dev/null 2>&1; then
    python3 - "$url" <<'PY'
import sys
import urllib.request

with urllib.request.urlopen(sys.argv[1], timeout=5) as response:
    raise SystemExit(0 if response.status == 200 else 1)
PY
  else
    warn "sem curl nem python3 para o healthcheck HTTP"
    return 1
  fi
}

healthcheck_once() {
  local bind="${ORI_SIEM_BIND:-$BIND_ADDRESS}" port="${ORI_SIEM_PORT:-$PORT}"
  local check_host="$bind"
  [[ "$check_host" == "0.0.0.0" || "$check_host" == "::" ]] && check_host="127.0.0.1"

  local failures=0
  if staged; then
    log "[staging] systemd/HTTP do host não são verificados; checando arquivos e import."
  elif command -v systemctl >/dev/null 2>&1 && [[ -f "$SYSTEMD_DIR/$SERVICE_NAME" ]]; then
    if systemctl is-active --quiet "$SERVICE_NAME"; then
      log "systemd: $SERVICE_NAME ativo"
    else
      warn "systemd: $SERVICE_NAME não está ativo"
      failures=$((failures + 1))
    fi
  fi

  if [[ -r "$APP_DIR/frontend/dashboard/index.html" ]]; then
    log "dashboard: arquivos presentes"
  else
    warn "dashboard: index.html não encontrado em $APP_DIR"
    failures=$((failures + 1))
  fi

  if [[ -x "$VENV_DIR/bin/python" ]]; then
    if PYTHONPATH="$APP_DIR/src" "$VENV_DIR/bin/python" -c 'import siem_soar, yaml' >/dev/null 2>&1; then
      log "Python: pacote siem_soar e PyYAML importáveis no venv"
    else
      warn "Python: falha ao importar siem_soar/yaml no venv"
      failures=$((failures + 1))
    fi
  elif staged && command -v python3 >/dev/null 2>&1; then
    if PYTHONPATH="$APP_DIR/src" python3 -c 'import siem_soar' >/dev/null 2>&1; then
      log "Python: pacote siem_soar importável (staging, python do host)"
    else
      warn "Python: falha ao importar siem_soar (staging)"
      failures=$((failures + 1))
    fi
  fi

  if [[ -f "$CONFIG_FILE" ]]; then
    local perms
    perms="$(stat -c %a -- "$CONFIG_FILE" 2>/dev/null || echo 640)"
    if (( (8#$perms & 8#007) != 0 )); then
      warn "configuração acessível a outros usuários (modo $perms): $CONFIG_FILE"
      failures=$((failures + 1))
    else
      log "configuração: permissões restritas ($perms)"
    fi
  fi

  if ! staged; then
    if http_check "$check_host" "$port" 2>/dev/null; then
      log "HTTP: dashboard respondeu em http://$check_host:$port/"
    else
      warn "HTTP: dashboard não respondeu em http://$check_host:$port/"
      failures=$((failures + 1))
    fi
  fi

  (( failures == 0 ))
}

healthcheck_with_wait() {
  if (( DRY_RUN )); then
    log "[dry-run] verificar systemd, permissões, import Python e HTTP em http://$BIND_ADDRESS:$PORT/"
    return 0
  fi
  local wait="$WAIT_SECONDS"
  if [[ -z "$wait" ]]; then
    if staged; then
      wait=0
    elif [[ "$COMMAND" == "install" || "$COMMAND" == "upgrade" || "$COMMAND" == "restore" ]]; then
      if [[ "$RUNTIME" == "native" ]]; then wait=30; else wait=120; fi
    else
      wait=0
    fi
  fi
  if (( wait == 0 )); then
    healthcheck_once
    return $?
  fi
  local deadline=$((SECONDS + wait)) attempt=0 output
  output="$(mktemp "${TMPDIR:-/tmp}/ori-siem-health.XXXXXX")"
  register_temp "$output"
  while :; do
    attempt=$((attempt + 1))
    if healthcheck_once >"$output" 2>&1; then
      cat "$output"
      return 0
    fi
    if (( SECONDS >= deadline )); then
      cat "$output" >&2
      warn "healthcheck não passou em ${wait}s ($attempt tentativas)."
      return 1
    fi
    sleep 2
  done
}

status_installation() {
  load_installed_config
  if (( DRY_RUN )); then
    log "[dry-run] systemctl status $SERVICE_NAME $HEALTH_TIMER_NAME; healthcheck"
    return 0
  fi
  if staged; then
    log "[staging] instalação em $ROOT_PREFIX (mode=$MODE runtime=$RUNTIME bind=$BIND_ADDRESS:$PORT)"
  else
    systemctl --no-pager --full status "$SERVICE_NAME" "$HEALTH_TIMER_NAME" || true
  fi
  healthcheck_with_wait
}

# ---------- uninstall ----------

assert_safe_removal() {
  local path="$1"
  case "$path" in
    */opt/ori-siem/app|*/opt/ori-siem/venv|*/opt/ori-siem/compose.yml|\
    */opt/ori-siem/VERSION|*/etc/ori-siem|*/var/lib/ori-siem|\
    */var/log/ori-siem|*/var/backups/ori-siem|\
    */etc/systemd/system/ori-siem.service|\
    */etc/systemd/system/ori-siem-healthcheck.service|\
    */etc/systemd/system/ori-siem-healthcheck.timer)
      ;;
    *) die "recusando remover caminho inesperado: $path" ;;
  esac
}

uninstall_installation() {
  load_installed_config
  validate_options uninstall
  require_root
  if (( PURGE )); then
    confirm "Desinstalar ORI SIEM e APAGAR dados, configuração, backups e usuário?"
  else
    confirm "Desinstalar ORI SIEM preservando dados e configuração?"
  fi

  if staged && (( ! DRY_RUN )); then
    log "[staging] systemd/UFW/contêiner/usuário do host não são alterados."
  else
    run_optional systemctl disable --now "$HEALTH_TIMER_NAME" "$SERVICE_NAME"
    detect_compose_cmds
    if [[ "$RUNTIME" == "docker" && -f "$PREFIX/compose.yml" ]]; then
      # shellcheck disable=SC2086
      run_optional $DOCKER_COMPOSE_CMD -f "$PREFIX/compose.yml" down
    elif [[ "$RUNTIME" == "podman" && -f "$PREFIX/compose.yml" ]]; then
      run_optional "$PODMAN_COMPOSE_CMD" -f "$PREFIX/compose.yml" down
    fi
    if [[ -n "$UFW_SOURCE" ]]; then
      log "UFW: removendo regra $UFW_SOURCE -> $PORT/tcp."
      run_optional ufw delete allow from "$UFW_SOURCE" to any port "$PORT" proto tcp
    fi
  fi

  local unit
  for unit in "$SERVICE_NAME" "$HEALTH_SERVICE_NAME" "$HEALTH_TIMER_NAME"; do
    assert_safe_removal "$SYSTEMD_DIR/$unit"
  done
  run rm -f "$SYSTEMD_DIR/$SERVICE_NAME" "$SYSTEMD_DIR/$HEALTH_SERVICE_NAME" "$SYSTEMD_DIR/$HEALTH_TIMER_NAME"
  if staged && (( ! DRY_RUN )); then
    log "[staging] daemon-reload do host ignorado."
  else
    run systemctl daemon-reload
  fi
  assert_safe_removal "$APP_DIR"
  assert_safe_removal "$VENV_DIR"
  run rm -rf "$APP_DIR" "$VENV_DIR" "$PREFIX/compose.yml" "$PREFIX/VERSION"
  run_optional rmdir "$PREFIX"

  if (( PURGE )); then
    assert_safe_removal "$CONFIG_DIR"
    assert_safe_removal "$DATA_DIR"
    assert_safe_removal "$LOG_DIR"
    assert_safe_removal "$BACKUP_DIR"
    run rm -rf "$CONFIG_DIR" "$DATA_DIR" "$LOG_DIR" "$BACKUP_DIR"
    if (( DRY_RUN )); then
      log "[dry-run] remover usuário/grupo $SERVICE_USER/$SERVICE_GROUP"
    elif staged; then
      log "[staging] usuário/grupo do host não são removidos."
    else
      userdel "$SERVICE_USER" 2>/dev/null || true
      groupdel "$SERVICE_GROUP" 2>/dev/null || true
    fi
  else
    log "Preservados: $CONFIG_DIR, $DATA_DIR, $LOG_DIR e $BACKUP_DIR"
  fi
  log "Desinstalação concluída."
}

# ---------- argumentos / main ----------

set_command() {
  if [[ -n "$COMMAND" && "$COMMAND" != "$1" ]]; then
    die "comando duplicado/conflitante: $COMMAND e $1"
  fi
  COMMAND="$1"
}

parse_arguments() {
  while (($#)); do
    case "$1" in
      install|upgrade|backup|restore|verify-backup|uninstall|healthcheck|status)
        set_command "$1"; shift ;;
      --dry-run) DRY_RUN=1; shift ;;
      --yes) ASSUME_YES=1; shift ;;
      --mode) MODE="${2:?valor ausente para --mode}"; EXPLICIT_MODE=1; shift 2 ;;
      --mode=*) MODE="${1#*=}"; EXPLICIT_MODE=1; shift ;;
      --runtime) RUNTIME="${2:?valor ausente para --runtime}"; EXPLICIT_RUNTIME=1; shift 2 ;;
      --runtime=*) RUNTIME="${1#*=}"; EXPLICIT_RUNTIME=1; shift ;;
      --bind) BIND_ADDRESS="${2:?valor ausente para --bind}"; EXPLICIT_BIND=1; shift 2 ;;
      --bind=*) BIND_ADDRESS="${1#*=}"; EXPLICIT_BIND=1; shift ;;
      --port) PORT="${2:?valor ausente para --port}"; EXPLICIT_PORT=1; shift 2 ;;
      --port=*) PORT="${1#*=}"; EXPLICIT_PORT=1; shift ;;
      --container-image) CONTAINER_IMAGE="${2:?valor ausente para --container-image}"; EXPLICIT_IMAGE=1; shift 2 ;;
      --container-image=*) CONTAINER_IMAGE="${1#*=}"; EXPLICIT_IMAGE=1; shift ;;
      --enable-ufw) ENABLE_UFW=1; EXPLICIT_UFW=1; shift ;;
      --disable-ufw) ENABLE_UFW=0; UFW_SOURCE=""; EXPLICIT_UFW=1; shift ;;
      --ufw-source) UFW_SOURCE="${2:?valor ausente para --ufw-source}"; EXPLICIT_UFW=1; shift 2 ;;
      --ufw-source=*) UFW_SOURCE="${1#*=}"; EXPLICIT_UFW=1; shift ;;
      --acknowledge-no-tls) ACK_NO_TLS=1; shift ;;
      --encrypt) ENCRYPT=1; shift ;;
      --passphrase-file) PASSPHRASE_FILE="${2:?valor ausente para --passphrase-file}"; ENCRYPT=1; shift 2 ;;
      --passphrase-file=*) PASSPHRASE_FILE="${1#*=}"; ENCRYPT=1; shift ;;
      --backup-file) BACKUP_FILE="${2:?valor ausente para --backup-file}"; shift 2 ;;
      --backup-file=*) BACKUP_FILE="${1#*=}"; shift ;;
      --allow-missing-checksum) ALLOW_MISSING_CHECKSUM=1; shift ;;
      --keep) KEEP_BACKUPS="${2:?valor ausente para --keep}"; shift 2 ;;
      --keep=*) KEEP_BACKUPS="${1#*=}"; shift ;;
      --no-healthcheck) NO_HEALTHCHECK=1; shift ;;
      --wait) WAIT_SECONDS="${2:?valor ausente para --wait}"; shift 2 ;;
      --wait=*) WAIT_SECONDS="${1#*=}"; shift ;;
      --root-prefix) ROOT_PREFIX="${2:?valor ausente para --root-prefix}"; shift 2 ;;
      --root-prefix=*) ROOT_PREFIX="${1#*=}"; shift ;;
      --purge) PURGE=1; shift ;;
      -h|--help) usage; exit 0 ;;
      *) die "argumento desconhecido: $1 (use --help)" ;;
    esac
  done
  [[ -n "$COMMAND" ]] || COMMAND="install"
}

main() {
  parse_arguments "$@"
  finalize_paths
  case "$COMMAND" in
    install|upgrade) install_or_upgrade ;;
    backup)
      load_installed_config
      validate_options backup
      require_root
      confirm "Criar backup do ORI SIEM em $BACKUP_DIR?"
      backup_installation "manual"
      ;;
    verify-backup)
      validate_options verify
      if (( DRY_RUN )) && [[ -z "$BACKUP_FILE" ]]; then
        log "[dry-run] verificar checksum SHA-256, decifrar se .gpg e validar entradas do backup."
      else
        verify_backup_file "$BACKUP_FILE"
        log "Backup íntegro e válido: $BACKUP_FILE"
      fi
      ;;
    restore) restore_installation ;;
    uninstall) uninstall_installation ;;
    healthcheck)
      load_installed_config
      validate_options healthcheck
      healthcheck_with_wait
      ;;
    status) status_installation ;;
    *) die "comando desconhecido: $COMMAND" ;;
  esac
}

main "$@"
