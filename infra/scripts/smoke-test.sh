#!/usr/bin/env bash
# Smoke test pós-deploy do lab ORI SIEM (somente leitura, falha alto).
# Uso:
#   ./smoke-test.sh <host-ssh> [usuario]   # via SSH (padrão: oriops)
#   ./smoke-test.sh --local                # rodando na própria VM
# Variáveis: ORI_SMOKE_PORT (8080), ORI_SMOKE_DISK_MAX_PCT (90)
# Verifica: cloud-init concluído, serviço ativo, dashboard HTTP 200 com
# marcador ORI SIEM, NENHUM listener público além do SSH (dashboard preso
# ao loopback), sshd sem senha/root, UFW ativo deny-incoming, fail2ban
# ativo, disco abaixo do teto. Qualquer falha => exit != 0.
set -euo pipefail

run_checks() {
  cat <<'EOS'
set -uo pipefail
PORT="${ORI_SMOKE_PORT:-8080}"
DISK_MAX="${ORI_SMOKE_DISK_MAX_PCT:-90}"
failures=0
ok()   { echo "OK    $*"; }
fail() { echo "FALHA $*"; failures=$((failures + 1)); }

echo "== sistema =="; uname -srm; lsb_release -ds 2>/dev/null || true

if command -v cloud-init >/dev/null 2>&1; then
  ci_status="$(cloud-init status 2>/dev/null | awk '{print $2}')"
  if [[ "$ci_status" == "done" ]]; then ok "cloud-init done"
  else fail "cloud-init status=${ci_status:-desconhecido} (bootstrap incompleto?)"; fi
fi

if systemctl is-active --quiet ori-siem.service; then ok "ori-siem.service ativo"
else fail "ori-siem.service não está ativo"; fi

body="$(curl -fsS --max-time 5 "http://127.0.0.1:${PORT}/" 2>/dev/null || true)"
if [[ "$body" == *"ORI SIEM"* ]]; then ok "dashboard local HTTP 200 com marcador ORI SIEM (canário sintético)"
else fail "dashboard local não respondeu com marcador ORI SIEM em 127.0.0.1:${PORT}"; fi

# Listeners: fora do loopback só o SSH (22) pode escutar. Dashboard,
# Grafana (3000), Prometheus (9090) e node-exporter (9100) são privados.
echo "== listeners TCP =="
listeners="$(ss -tlnH 2>/dev/null | awk '{print $4}')"
echo "$listeners"
public="$(echo "$listeners" | grep -vE '^(127\.|\[::1\])' | grep -vE ':22$' || true)"
if [[ -z "$public" ]]; then ok "nenhum listener público além do SSH"
else fail "listener(s) público(s) inesperado(s): $(echo "$public" | tr '\n' ' ')"; fi
if echo "$listeners" | grep -qE "^127\.0\.0\.1:${PORT}\$"; then ok "dashboard preso a 127.0.0.1:${PORT}"
else fail "dashboard não está escutando em 127.0.0.1:${PORT}"; fi

# sshd efetivo (não só o arquivo): senha e root proibidos.
sshd_t="$(sudo -n /usr/sbin/sshd -T 2>/dev/null || /usr/sbin/sshd -T 2>/dev/null || true)"
if [[ -n "$sshd_t" ]]; then
  grep -qi '^passwordauthentication no$' <<<"$sshd_t" && ok "sshd PasswordAuthentication no" || fail "sshd aceita senha"
  grep -qi '^permitrootlogin no$' <<<"$sshd_t" && ok "sshd PermitRootLogin no" || fail "sshd permite root"
else
  fail "não foi possível ler sshd -T"
fi

ufw_status="$(sudo -n ufw status verbose 2>/dev/null || true)"
if grep -qi '^Status: active' <<<"$ufw_status"; then ok "UFW ativo"; else fail "UFW inativo"; fi
if grep -qi 'Default: deny (incoming)' <<<"$ufw_status"; then ok "UFW default deny incoming"
else fail "UFW sem default deny incoming"; fi
if grep -q '22/tcp' <<<"$ufw_status"; then ok "UFW com regra SSH restrita"; else fail "UFW sem regra SSH"; fi

if systemctl is-active --quiet fail2ban; then ok "fail2ban ativo"; else fail "fail2ban inativo"; fi

disk_pct="$(df -P / | awk 'NR==2 {gsub("%","",$5); print $5}')"
if [[ "$disk_pct" =~ ^[0-9]+$ ]] && (( disk_pct < DISK_MAX )); then ok "disco raiz em ${disk_pct}% (< ${DISK_MAX}%)"
else fail "disco raiz em ${disk_pct:-?}% (teto ${DISK_MAX}%)"; fi
free -h | head -2

if command -v timedatectl >/dev/null 2>&1; then
  if timedatectl show -p NTPSynchronized --value 2>/dev/null | grep -qi '^yes$'; then ok "relógio sincronizado (NTP)"
  else echo "AVISO relógio ainda não sincronizado (timestamps de log podem derivar)"; fi
fi

if (( failures > 0 )); then echo "SMOKE FALHOU (${failures} verificação(ões))"; exit 1; fi
echo "SMOKE OK"
EOS
}

if [[ "${1:-}" == "--local" ]]; then
  run_checks | bash -s
else
  HOST="${1:?uso: smoke-test.sh <host> [usuario] | smoke-test.sh --local}"
  USER_SSH="${2:-oriops}"
  run_checks | ssh -o BatchMode=yes -o ConnectTimeout=10 \
    -o StrictHostKeyChecking=yes "${USER_SSH}@${HOST}" bash -s
fi
