#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""ORI SIEM · Atualização gradual dos agentes (ORI AGENT e motor de fluxo).

Fluxo: inventário -> versão atual por host -> alvo (config/--target-version)
-> aprovação humana se houver salto de versão maior -> grupo CANÁRIO (primeiro)
-> espera de observação + health check -> promoção aos demais grupos ->
relatório por grupo -> ROLLBACK por grupo em caso de falha.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "lib"))
import ori_common as oc  # noqa: E402

COMPONENT = "agents"


# ------------------------------------------------------------------ versões
def parse_version(v):
    parts = [int(n) for n in re.findall(r"\d+", str(v or ""))[:3]]
    return parts + [0] * (3 - len(parts))


def classify(cur, new):
    a, b = parse_version(cur), parse_version(new)
    if b == a:
        return "same"
    if b[0] > a[0]:
        return "major"
    if (b[0], b[1]) > (a[0], a[1]):
        return "minor"
    return "patch"


# ------------------------------------------------------------------ inventário
def load_inventory(cfg, override=None):
    p = Path(override or cfg["agents"].get("inventory_file")
             or (oc.ETC_DIR / "inventory.json"))
    data = oc.read_json(p, {}) or {}
    return [a for a in (data.get("agents") or []) if a.get("id")]


def group_order(cfg, agents):
    canary = cfg["agents"].get("canary_group", "canario")
    groups = {}
    for a in agents:
        groups.setdefault(a.get("group") or "producao", []).append(a)
    ordered = []
    if canary in groups:
        ordered.append(canary)
    ordered += sorted(g for g in groups if g != canary)
    return ordered, groups


# ------------------------------------------------------------------ HTTP
def http_get(url, timeout=10):
    try:
        with urllib.request.urlopen(url, timeout=timeout) as r:
            return r.status, r.read(65536).decode("utf-8", "replace")
    except urllib.error.HTTPError as exc:
        return exc.code, ""
    except Exception as exc:
        return 0, str(exc)


def fetch_version(agent, timeout=10):
    url = agent.get("version_url") or ""
    if not url:
        return None, "version_url ausente"
    status, body = http_get(url, timeout=timeout)
    if status != 200:
        return None, f"http {status}"
    try:
        data = json.loads(body)
        if isinstance(data, dict):
            for key in ("version", "versao", "data", "build"):
                v = data.get(key)
                if isinstance(v, dict):
                    v = v.get("version") or v.get("versao")
                if v:
                    return str(v).strip(), "ok"
    except Exception:
        pass
    line = (body or "").strip().splitlines()
    if line and line[0].strip():
        return line[0].strip().split()[0], "ok"
    return None, "versão não legível na resposta"


def agent_health(agent):
    url = agent.get("health_url") or ""
    if url:
        expect = int(agent.get("health_expect_status", 200))
        status, _ = http_get(url, timeout=10)
        return status == expect, {"type": "http", "status": status, "expect": expect}
    cmd = agent.get("health_command") or []
    if cmd:
        r = oc.run(cmd, timeout=int(agent.get("health_timeout_s", 30)))
        return r["rc"] == 0, {"type": "command", "rc": r["rc"], "stderr": r["err"][-300:]}
    return True, {"type": "none", "detail": "sem health_url/health_command configurado"}


def wait_health(agent, cfg, delay=3):
    total = int(cfg["agents"].get("health_timeout_s", 20))
    tries = max(1, total // delay)
    last = {}
    for i in range(1, tries + 1):
        ok, detail = agent_health(agent)
        last = {"tentativa": i, "ok": ok, **detail}
        if ok:
            return True, last
        if i < tries:
            time.sleep(delay)
    return False, last


# ------------------------------------------------------------------ comandos
def expand(template, version):
    return [str(x).replace("{version}", str(version)) for x in (template or [])]


def run_agent_command(agent, field, version, cfg, timeout=1800):
    cmd = expand(agent.get(field), version)
    if not cmd:
        return {"rc": 0, "out": "sem comando configurado", "err": "", "skipped": True}
    return oc.run(cmd, timeout=int(agent.get("command_timeout", timeout)))


def update_one(agent, target, cfg, real):
    """Atualiza um host. Retorna registro do resultado (sem mutação em dry-run)."""
    rec = {"id": agent["id"], "kind": agent.get("kind"), "address": agent.get("address"),
           "from": agent.get("_current"), "to": target, "ok": False}
    if not real:
        rec.update(ok=True, acao="simulacao")
        return rec
    oc.audit(COMPONENT, "agent_update", "start", agent=agent["id"],
             from_=agent.get("_current"), to=target)
    r = run_agent_command(agent, "update_command", target, cfg)
    rec["rc"] = r["rc"]
    if r["rc"] != 0:
        rec["stderr"] = r["err"][-600:]
        rec["acao"] = "falha_comando"
        oc.audit(COMPONENT, "agent_update", "error", agent=agent["id"], rc=r["rc"])
        return rec
    ok, health = wait_health(agent, cfg)
    rec["health"] = health
    rec["acao"] = "atualizado" if ok else "falha_health"
    rec["ok"] = ok
    oc.audit(COMPONENT, "agent_update", "ok" if ok else "error",
             agent=agent["id"], to=target, health=health)
    return rec


def rollback_one(agent, previous, cfg):
    rec = {"id": agent["id"], "to": previous, "ok": False}
    r = run_agent_command(agent, "rollback_command", previous, cfg)
    rec["rc"] = r["rc"]
    if r["rc"] != 0:
        rec["stderr"] = r["err"][-600:]
        rec["acao"] = "falha_comando_rollback"
        oc.audit(COMPONENT, "agent_rollback", "error", agent=agent["id"], rc=r["rc"])
        return rec
    ok, health = wait_health(agent, cfg)
    rec["health"] = health
    rec["ok"] = ok
    rec["acao"] = "revertido" if ok else "falha_health_rollback"
    oc.audit(COMPONENT, "agent_rollback", "ok" if ok else "error",
             agent=agent["id"], to=previous, health=health)
    return rec


# ------------------------------------------------------------------ relatório
def write_report(payload):
    d = oc.STATE_DIR / "reports"
    d.mkdir(parents=True, exist_ok=True)
    p = d / ("agents-" + time.strftime("%Y%m%dT%H%M%S", time.gmtime()) + ".json")
    oc.write_json_atomic(p, payload)
    return str(p)


# ------------------------------------------------------------------ principal
def main():
    ap = argparse.ArgumentParser(description="Atualização gradual dos agentes (ORI SIEM)")
    ap.add_argument("--apply", action="store_true", help="execução real (exige mode=enforce)")
    ap.add_argument("--check-only", action="store_true")
    ap.add_argument("--ignore-window", action="store_true")
    ap.add_argument("--target-version", default=None, help="versão alvo (sobrepõe a config)")
    ap.add_argument("--group", default=None, help="limita a um único grupo")
    ap.add_argument("--inventory", default=None, help="caminho do inventário")
    args = ap.parse_args()

    cfg = oc.load_config()
    oc.ensure_dirs()
    real = bool(args.apply and cfg.get("mode") == "enforce" and not args.check_only)

    result = {"component": COMPONENT, "ts": oc.iso(), "site": cfg.get("site"),
              "mode": cfg.get("mode"), "real": real, "grupos": {}}

    if not args.ignore_window and not args.check_only:
        ok, why = oc.in_window(cfg, "agents")
        if not ok:
            result.update(status="fora_da_janela", detail=why)
            oc.audit(COMPONENT, "run", "skipped_window", detail=why)
            print(json.dumps(result, ensure_ascii=False, indent=2))
            return 0

    agents = load_inventory(cfg, args.inventory)
    if not agents:
        result.update(status="erro", detail="inventário sem agentes")
        print(json.dumps(result, ensure_ascii=False, indent=2))
        return 1

    target = args.target_version or cfg["agents"].get("desired_version")
    if not target:
        result.update(status="sem_alvo_definido",
                      detail="defina agents.desired_version no config.json ou use --target-version")
        oc.audit(COMPONENT, "run", "skipped_no_target")
        print(json.dumps(result, ensure_ascii=False, indent=2))
        return 0
    result["alvo"] = target

    # 1) versão atual de cada host
    for a in agents:
        v, detail = fetch_version(a)
        a["_current"] = v or "desconhecida"
        a["_probe"] = detail

    ordered, groups = group_order(cfg, agents)
    if args.group:
        ordered = [g for g in ordered if g == args.group]
        if not ordered:
            result.update(status="erro", detail=f"grupo '{args.group}' não existe no inventário")
            print(json.dumps(result, ensure_ascii=False, indent=2))
            return 1

    # 2) plano por grupo
    plan, major_jump = {}, False
    for g in ordered:
        rows = []
        for a in groups[g]:
            cur = a["_current"]
            kind = classify(cur, target) if cur and cur != "desconhecida" else "minor"
            if kind == "major":
                major_jump = True
            rows.append({"id": a["id"], "kind": a.get("kind"), "address": a.get("address"),
                         "de": cur, "para": target, "tipo": kind,
                         "atualizar": kind != "same"})
        plan[g] = rows
    result["plano"] = plan
    result["salto_versao_maior"] = major_jump

    # 3) governança: salto de versão maior exige aprovação humana
    approval_payload = {"alvo": target,
                        "hosts": sorted((r["id"], r["de"], r["tipo"])
                                        for g in plan for r in plan[g] if r["atualizar"])}
    approval_id = None
    if major_jump:
        st, rec = oc.approval_status(cfg, COMPONENT, "update", approval_payload)
        if st != "approved":
            if st in ("none", "expired", "denied"):
                rec = oc.request_approval(
                    cfg, COMPONENT, "update",
                    f"Atualização de agentes para {target} inclui salto de versão maior",
                    payload=approval_payload)
                st = "pending"
            result.update(status="aguardando_aprovacao", approval_id=rec["id"],
                          approval_status=st, detail=rec.get("reason"))
            oc.audit(COMPONENT, "plan", "awaiting_approval",
                     approval_id=rec["id"], payload=approval_payload)
            result["report_file"] = write_report(result)
            print(json.dumps(result, ensure_ascii=False, indent=2))
            return 0
        approval_id = rec["id"]

    # 4) execução
    if args.check_only or not real:
        result.update(status="simulacao",
                      detail="dry-run: nenhum agente atualizado")
        oc.audit(COMPONENT, "plan", "dry_run",
                 hosts=[r["id"] for g in plan for r in plan[g] if r["atualizar"]])
        result["report_file"] = write_report(result)
        print(json.dumps(result, ensure_ascii=False, indent=2))
        return 0

    oc.audit(COMPONENT, "update", "start", alvo=target, approval_id=approval_id)
    canary = cfg["agents"].get("canary_group", "canario")
    soak = int(cfg["agents"].get("soak_seconds", 60))
    aborted = False

    for g in ordered:
        rows = [r for r in plan[g] if r["atualizar"]]
        grec = {"alvo": target, "hosts": [], "status": "sem_mudanca"}
        if not rows:
            result["grupos"][g] = grec
            continue

        updated, failed = [], []
        for row in rows:
            agent = next(a for a in groups[g] if a["id"] == row["id"])
            rec = update_one(agent, target, cfg, real)
            grec["hosts"].append(rec)
            (updated if rec["ok"] else failed).append(rec)

        # rollback do grupo inteiro se qualquer host falhar
        if failed:
            rb = []
            for rec in updated:
                agent = next(a for a in groups[g] if a["id"] == rec["id"])
                rb.append(rollback_one(agent, rec["from"], cfg))
            grec.update(status="rollback", rollback=rb)
            oc.notify(cfg, f"[ORI] Atualização de agentes revertida no grupo {g}",
                      json.dumps({"alvo": target, "falhas": failed, "rollback": rb},
                                 ensure_ascii=False, default=str),
                      severity="critical", component=COMPONENT)
            result["grupos"][g] = grec
            aborted = True
            result.update(status="rollback", detail=f"falha no grupo '{g}'; promoção interrompida")
            break

        grec["status"] = "ok"
        result["grupos"][g] = grec

        # canário: observação antes de promover os demais
        if g == canary and ordered.index(g) < len(ordered) - 1:
            if soak > 0:
                time.sleep(soak)
            recheck_ok, recheck = True, {}
            for row in rows:
                agent = next(a for a in groups[g] if a["id"] == row["id"])
                ok, detail = agent_health(agent)
                recheck[row["id"]] = detail
                if not ok:
                    recheck_ok = False
            grec["revalidacao_canario"] = {"ok": recheck_ok, "detalhe": recheck}
            if not recheck_ok:
                rb = [rollback_one(next(a for a in groups[g] if a["id"] == r["id"]),
                                   r["from"], cfg) for r in rows]
                grec.update(status="rollback", rollback=rb)
                oc.audit(COMPONENT, "canary", "failed", detalhe=recheck)
                oc.notify(cfg, "[ORI] Canário falhou na revalidação; promoção interrompida",
                          json.dumps({"alvo": target, "detalhe": recheck}, ensure_ascii=False),
                          severity="critical", component=COMPONENT)
                aborted = True
                result.update(status="canario_falhou",
                              detail="revalidação do canário falhou; grupos restantes não atualizados")
                break

    if not aborted:
        result.update(status="ok",
                      detail="todos os grupos atualizados e saudáveis")
        oc.audit(COMPONENT, "update", "ok", alvo=target)
    if approval_id:
        oc.consume_approval(approval_id, "atualização de agentes executada")

    result["report_file"] = write_report(result)
    print(json.dumps(result, ensure_ascii=False, indent=2, default=str))
    return 0 if result["status"] == "ok" else 2


if __name__ == "__main__":
    sys.exit(main())