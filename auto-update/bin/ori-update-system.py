#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""ORI SIEM · Atualização do sistema operacional (Linux/Ubuntu) via apt.

Fluxo: janela -> apt-get update -> inventário de atualizações -> aplica
somente segurança -> diff de versões (pacote, versão anterior/nova) ->
reinicialização somente com aprovação e em janela.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "lib"))
import ori_common as oc  # noqa: E402

COMPONENT = "system"
INST_RE = re.compile(r"^Inst\s+(\S+)\s+\[([^\]]+)\]\s+\(([^)]+)\)(.*)$")


def snapshot():
    r = oc.run(["dpkg-query", "-W", "-f=${Package}\t${Version}\n"], timeout=180)
    out = {}
    for line in r["out"].splitlines():
        if "\t" in line:
            name, ver = line.split("\t", 1)
            out[name] = ver.strip()
    return out


def upgradable():
    r = oc.run(["apt-get", "-s", "-o", "Debug::NoLocking=1",
                "-o", "Dpkg::Use-Pty=0", "upgrade"], timeout=900)
    items = []
    for line in r["out"].splitlines():
        m = INST_RE.match(line.strip())
        if not m:
            continue
        name, old, new, rest = m.groups()
        new_ver = new.split()[0]
        items.append({
            "package": name,
            "from": old,
            "to": new_ver,
            "security": "security" in rest.lower(),
            "origin": rest.strip()[:200],
        })
    return items, r


def apply_packages(cfg, packages):
    opts = [f"-oDpkg::Options::={o}" for o in cfg["system"].get("dpkg_options", [])]
    cmd = (["apt-get", "install", "--only-upgrade", "-y", "-o", "Dpkg::Use-Pty=0"]
           + opts + packages)
    return oc.run(cmd, timeout=3600)


def reboot_pending():
    return Path("/var/run/reboot-required").exists()


def handle_reboot(cfg, real):
    """Reinício só com aprovação registrada e dentro da janela 'reboot'."""
    if not reboot_pending():
        return {"pendente": False}
    st, rec = oc.approval_status(cfg, COMPONENT, "reboot")
    if st != "approved":
        rec = oc.request_approval(
            cfg, COMPONENT, "reboot",
            "Reinicialização necessária: /var/run/reboot-required presente após atualização de segurança",
        )
        return {"pendente": True, "status": "aguardando_aprovacao", "approval_id": rec["id"]}
    ok, why = oc.in_window(cfg, "reboot")
    if not ok:
        return {"pendente": True, "status": "aguardando_janela",
                "detail": why, "approval_id": rec["id"]}
    if not real:
        return {"pendente": True, "status": "simulacao", "approval_id": rec["id"]}
    oc.audit(COMPONENT, "reboot", "start", approval_id=rec["id"],
             aprovado_por=rec.get("decided_by"))
    oc.run(["systemctl", "reboot"], timeout=30)
    oc.consume_approval(rec["id"], "reinicialização disparada")
    return {"pendente": False, "status": "reiniciando", "approval_id": rec["id"]}


def main():
    ap = argparse.ArgumentParser(description="Atualização do sistema operacional (ORI SIEM)")
    ap.add_argument("--apply", action="store_true",
                    help="permite execução real (exige mode=enforce na configuração)")
    ap.add_argument("--ignore-window", action="store_true",
                    help="ignora a janela (uso manual autorizado)")
    ap.add_argument("--check-only", action="store_true", help="apenas verifica")
    args = ap.parse_args()

    cfg = oc.load_config()
    oc.ensure_dirs()
    real = bool(args.apply and cfg.get("mode") == "enforce" and not args.check_only)
    result = {"component": COMPONENT, "ts": oc.iso(), "site": cfg.get("site"),
              "mode": cfg.get("mode"), "real": real}

    if not args.ignore_window:
        ok, why = oc.in_window(cfg, "security")
        if not ok:
            result.update(status="fora_da_janela", detail=why)
            oc.audit(COMPONENT, "run", "skipped_window", detail=why)
            print(json.dumps(result, ensure_ascii=False, indent=2))
            return 0

    up = oc.run(["apt-get", "-o", "Dpkg::Use-Pty=0", "update"], timeout=1800)
    if up["rc"] != 0:
        result.update(status="erro", detail="apt-get update falhou",
                      stderr=up["err"][-2000:])
        oc.audit(COMPONENT, "apt_update", "error", rc=up["rc"], stderr=up["err"][-500:])
        oc.notify(cfg, "[ORI] Falha no apt-get update", up["err"][-1500:],
                  severity="error", component=COMPONENT)
        print(json.dumps(result, ensure_ascii=False, indent=2))
        return 1
    oc.audit(COMPONENT, "apt_update", "ok")

    items, _ = upgradable()
    excl = set(cfg["system"].get("exclude_packages") or [])
    items = [i for i in items if i["package"] not in excl]
    target = [i for i in items if i["security"]] if cfg["system"].get("security_only", True) else items

    result["disponiveis"] = len(items)
    result["alvo"] = target

    if not target:
        result.update(status="sem_atualizacoes",
                      detail="nenhuma atualização de segurança pendente")
        oc.audit(COMPONENT, "plan", "noop", disponiveis=len(items))
        result["reboot"] = handle_reboot(cfg, real)
        print(json.dumps(result, ensure_ascii=False, indent=2))
        return 0

    if not real:
        result.update(status="simulacao", detail="dry-run: nenhum pacote aplicado")
        oc.audit(COMPONENT, "plan", "dry_run", pacotes=[p["package"] for p in target])
        result["reboot"] = handle_reboot(cfg, False)
        print(json.dumps(result, ensure_ascii=False, indent=2))
        return 0

    names = [p["package"] for p in target]
    oc.audit(COMPONENT, "apply", "start", pacotes=names)
    res = apply_packages(cfg, names)
    after = snapshot()

    changed, failed = [], []
    for p in target:
        if after.get(p["package"]) == p["to"]:
            changed.append({"package": p["package"], "from": p["from"],
                            "to": after.get(p["package"]), "security": p["security"]})
        else:
            failed.append({"package": p["package"], "esperado": p["to"],
                           "atual": after.get(p["package"])})

    if cfg["system"].get("autoremove") and res["rc"] == 0:
        oc.run(["apt-get", "autoremove", "-y", "-o", "Dpkg::Use-Pty=0"], timeout=900)

    status = "ok" if (res["rc"] == 0 and not failed) else "parcial"
    result.update(status=status, rc=res["rc"], stderr=res["err"][-2000:],
                  alterados=changed, falhas=failed)
    oc.audit(COMPONENT, "apply", status, alterados=changed, falhas=failed, rc=res["rc"])

    if status != "ok":
        oc.notify(cfg, "[ORI] Atualização do sistema com falhas",
                  json.dumps({"falhas": failed, "rc": res["rc"]}, ensure_ascii=False),
                  severity="error", component=COMPONENT)

    result["reboot"] = handle_reboot(cfg, True)
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0 if status == "ok" else 1


if __name__ == "__main__":
    sys.exit(main())