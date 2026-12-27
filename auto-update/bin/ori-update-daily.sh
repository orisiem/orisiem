#!/usr/bin/env bash
# ORI SIEM · Orquestrador da rotina diária de atualização.
# Executa os módulos em sequência, respeitando config.json (mode=dry-run por padrão)
# e imprime um JSON consolidado com o resultado de cada etapa.
set -uo pipefail

BASE="${ORI_UPDATE_HOME:-/opt/ori-update}/bin"
PY="${PYTHON_BIN:-/usr/bin/python3}"
STATE="${ORI_UPDATE_STATE:-/var/lib/ori-update}"
REPORTS="$STATE/reports"
FLAGS=()

for arg in "$@"; do
  case "$arg" in
    --check-only|--ignore-window) FLAGS+=("$arg") ;;
    *) echo "argumento desconhecido: $arg" >&2; exit 2 ;;
  esac
done

mkdir -p "$REPORTS"
RUN_ID="$(date -u +%Y%m%dT%H%M%SZ)"
OUT="$REPORTS/.run-$RUN_ID"
mkdir -p "$OUT"

declare -A RC
run_module() {
  local name="$1"; shift
  local script="$BASE/ori-update-$name.py"
  if [[ ! -f "$script" ]]; then
    RC["$name"]=127
    return 0
  fi
  "$PY" "$script" "${FLAGS[@]}" --apply >"$OUT/$name.json" 2>"$OUT/$name.err"
  RC["$name"]=$?
}

run_module system
run_module siem
run_module agents
run_module intel
run_module apts

"$PY" - "$OUT" "$RUN_ID" "${!RC[@]}" <<'PY'
import json, sys, pathlib
out = pathlib.Path(sys.argv[1]); run_id = sys.argv[2]; names = sys.argv[3:]
summary = {"run_id": run_id, "modulos": {}, "falhas": [], "aguardando_aprovacao": []}
for n in sorted(names):
    p = out / f"{n}.json"
    rec = {"rc": None, "status": "sem_saida"}
    if p.exists():
        try:
            data = json.loads(p.read_text(encoding="utf-8"))
            rec = {"status": data.get("status"), "modo": data.get("mode"),
                   "real": data.get("real"), "detalhe": data.get("detail")}
            if data.get("status") == "aguardando_aprovacao":
                summary["aguardando_aprovacao"].append(
                    {"modulo": n, "approval_id": data.get("approval_id"),
                     "detalhe": data.get("detail")})
        except Exception as exc:
            rec = {"status": "json_invalido", "detalhe": str(exc)}
    err = out / f"{n}.err"
    if err.exists() and err.stat().st_size:
        rec["stderr"] = err.read_text(encoding="utf-8")[-400:]
    summary["modulos"][n] = rec
    if rec.get("status") in ("erro", "parcial", "rollback", "canario_falhou", "fora_da_janela"):
        if rec.get("status") != "fora_da_janela":
            summary["falhas"].append({"modulo": n, "status": rec.get("status")})
summary["ok"] = not summary["falhas"]
print(json.dumps(summary, ensure_ascii=False, indent=2))
PY

rm -rf "$OUT"