#!/usr/bin/env bash
# Backup externo do lab ORI SIEM (3-2-1: a cópia sai da VM).
# Uso:
#   ./backup-lab.sh <host-ssh> [usuario] [dir-destino]
#   ./backup-lab.sh --dry-run <host-ssh>     # só mostra o plano
#   ./backup-lab.sh --verify <arquivo.tar.gz>  # checksum + conteúdo
# Fluxo: install.sh backup na VM -> scp para fora dela -> sha256 ->
# verificação do tar -> retenção local (ORI_BACKUP_KEEP, padrão 7).
# Destino padrão: ~/ori-siem-backups (FORA do repositório e da VM).
# RPO do lab: rodar diariamente => RPO <= 24h. Restore: ver infra/README.md.
set -euo pipefail

KEEP="${ORI_BACKUP_KEEP:-7}"
DEST_DEFAULT="${HOME}/ori-siem-backups"

verify_archive() {
  local archive="$1"
  [[ -f "$archive" ]] || { echo "ERRO: arquivo não existe: $archive" >&2; return 1; }
  if [[ -f "${archive}.sha256" ]]; then
    (cd "$(dirname "$archive")" && sha256sum -c "$(basename "$archive").sha256")
  else
    echo "AVISO: sem .sha256 ao lado de $archive (integridade não conferida)"
  fi
  # Conteúdo mínimo esperado do backup do install.sh (app/config/dados).
  local listing
  listing="$(tar -tzf "$archive")"
  grep -q '^etc/ori-siem/' <<<"$listing" || { echo "ERRO: backup sem etc/ori-siem/" >&2; return 1; }
  grep -q '^var/lib/ori-siem' <<<"$listing" || { echo "ERRO: backup sem var/lib/ori-siem" >&2; return 1; }
  echo "Backup íntegro: $archive ($(du -h "$archive" | cut -f1))"
}

case "${1:-}" in
  --verify)
    verify_archive "${2:?uso: backup-lab.sh --verify <arquivo.tar.gz>}"
    exit 0
    ;;
  --dry-run)
    HOST="${2:?uso: backup-lab.sh --dry-run <host>}"
    echo "[dry-run] ssh oriops@${HOST} sudo /opt/ori-siem/app/install.sh backup --yes"
    echo "[dry-run] scp do arquivo mais novo de /var/backups/ori-siem/ para ${3:-$DEST_DEFAULT}/"
    echo "[dry-run] sha256 + verificação do tar + retenção de ${KEEP} cópias locais"
    exit 0
    ;;
esac

HOST="${1:?uso: backup-lab.sh <host> [usuario] [dir-destino]}"
USER_SSH="${2:-oriops}"
DEST="${3:-$DEST_DEFAULT}"

# Backup dentro do repositório corre risco de commit acidental de dados.
case "$(mkdir -p "$DEST" && cd "$DEST" && pwd)" in
  */projetos/siem-soar|*/projetos/siem-soar/*)
    echo "ERRO: destino dentro do repositório; use um diretório externo (ex.: ~/ori-siem-backups)." >&2
    exit 1
    ;;
esac
chmod 700 "$DEST"

echo "== gerando backup na VM =="
ssh -o BatchMode=yes -o ConnectTimeout=10 "${USER_SSH}@${HOST}" \
  'sudo /opt/ori-siem/app/install.sh backup --yes'
remote_file="$(ssh -o BatchMode=yes -o ConnectTimeout=10 "${USER_SSH}@${HOST}" \
  'ls -t /var/backups/ori-siem/ori-siem-*.tar.gz | head -1')"
[[ -n "$remote_file" ]] || { echo "ERRO: nenhum backup encontrado na VM" >&2; exit 1; }

local_file="${DEST}/$(basename "$remote_file")"
echo "== copiando para fora da VM: ${local_file} =="
scp -o BatchMode=yes -o ConnectTimeout=10 "${USER_SSH}@${HOST}:${remote_file}" "$local_file" \
  || ssh -o BatchMode=yes "${USER_SSH}@${HOST}" "sudo cat '${remote_file}'" > "$local_file"
chmod 600 "$local_file"
(cd "$DEST" && sha256sum "$(basename "$local_file")" > "$(basename "$local_file").sha256")
chmod 600 "${local_file}.sha256"

verify_archive "$local_file"

echo "== retenção: mantendo ${KEEP} cópias mais recentes em ${DEST} =="
# shellcheck disable=SC2012
ls -t "$DEST"/ori-siem-*.tar.gz 2>/dev/null | tail -n "+$((KEEP + 1))" | while read -r old; do
  echo "removendo antigo: $old"
  rm -f "$old" "${old}.sha256"
done
echo "BACKUP OK: $local_file"
echo "Lembrete: copie também para mídia offline/segundo local (3-2-1-1-0) e cifre em repouso."
