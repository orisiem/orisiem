#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""ORI SIEM · Atualização do componente SIEM (ORI).

Fluxo: janela -> sync do repositório -> compara versão instalada x versão
disponível -> aprovação (versão maior e/ou reinício de serviço) -> backup com
manifesto -> aplicação -> migração -> reinício -> testes de fumaça ->
health check -> ROLLBACK automático em falha.
"""
from __future__ import annotations

import argparse
import json
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import time
import urllib.error
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "lib"))
import ori_common as oc  # noqa: E402

COMPONENT = "siem"
KEEP_BACKUPS = 5


# ------------------------------------------------------------------ versões
def parse_version(v):
    nums = re.findall(r"\d+", str(v or ""))
    parts = [int(n) for n in nums[:3]]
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


def installed_version(cfg):
    p = Path(cfg["siem"]["install_dir"]) / cfg["siem"].get("version_file", "VERSION")
    if p.exists():
        return p.read_text(encoding="utf-8").strip().splitlines()[0].strip()
    return "0.0.0"


# ------------------------------------------------------------------ git
def repo_dir(cfg):
    return Path(cfg["siem"].get("work_dir") or (oc.STATE_DIR / "repos" / "ori-siem"))


def git(args, cwd, timeout=600):
    return oc.run(["git", "-C", str(cwd)] + args, timeout=timeout)


def sync_repo(cfg):
    """Clona se necessário e busca a referência configurada. Retorna (ok, sha, detalhe)."""
    repo = cfg["siem"].get("repository") or ""
    ref = cfg["siem"].get("ref", "main")
    if not repo:
        return False, "", "repositório do SIEM não configurado (siem.repository)"
    work = repo_dir(cfg)
    work.parent.mkdir(parents=True, exist_ok=True)
    if not (work / ".git").exists():
        if work.exists():
            shutil.rmtree(work, ignore_errors=True)
        r = oc.run(["git", "clone", "--no-checkout", "--filter=blob:none", repo, str(work)],
                   timeout=1800)
        if r["rc"] != 0:
            return False, "", f"git clone falhou: {r['err'][-500:]}"
    f = git(["fetch", "--prune", "--tags", "origin"], work, timeout=1200)
    if f["rc"] != 0:
        return False, "", f"git fetch falhou: {f['err'][-500:]}"
    target = f"origin/{ref}"
    rv = git(["rev-parse", target], work, timeout=120)
    if rv["rc"] != 0:
        return False, "", f"referência '{ref}' não encontrada: {rv['err'][-300:]}"
    return True, rv["out"].strip(), "ok"


def remote_version(cfg, sha):
    work = repo_dir(cfg)
    vf = cfg["siem"].get("version_file", "VERSION")
    r = git(["show", f"{sha}:{vf}"], work, timeout=120)
    if r["rc"] != 0 or not r["out"].strip():
        return "0.0.0"
    return r["out"].strip().splitlines()[0].strip()


# ------------------------------------------------------------------ backup
def backup_root(cfg):
    return oc.BACKUP_DIR / "siem"


def create_backup(cfg, cur_version):
    oc.ensure_dirs()
    stamp = time.strftime("%Y%m%dT%H%M%S", time.gmtime())
    bdir = backup_root(cfg) / stamp
    bdir.mkdir(parents=True, exist_ok=True)
    archive = bdir / "payload.tar.gz"
    paths = [p for p in (cfg["siem"].get("backup_paths") or []) if Path(p).exists()]
    if not paths:
        return None, "nenhum caminho de backup existente"
    files = []
    total_bytes = 0
    for p in paths:
        pp = Path(p)
        if pp.is_file():
            total_bytes += pp.stat().st_size
            files.append({"path": str(pp), "size": pp.stat().st_size,
                          "sha256": oc.sha256_file(pp)})
            continue
        for f in pp.rglob("*"):
            if f.is_file() and not f.is_symlink():
                total_bytes += f.stat().st_size
                if len(files) < 5000:
                    files.append({"path": str(f), "size": f.stat().st_size,
                                  "sha256": oc.sha256_file(f)})
    with tarfile.open(archive, "w:gz") as tar:
        for p in paths:
            tar.add(p, arcname=str(p).lstrip("/"))
    manifest = {
        "backup_id": stamp,
        "component": COMPONENT,
        "created_at": oc.iso(),
        "host": oc.run(["hostname"], timeout=10)["out"].strip(),
        "version": cur_version,
        "paths": paths,
        "archive": str(archive),
        "archive_sha256": oc.sha256_file(archive),
        "archive_bytes": archive.stat().st_size,
        "original_bytes": total_bytes,
        "file_count": len(files),
        "files": files,
    }
    oc.write_json_atomic(bdir / "manifest.json", manifest)
    oc.audit(COMPONENT, "backup", "ok", backup_id=stamp,
             paths=paths, bytes=manifest["archive_bytes"], sha256=manifest["archive_sha256"])
    prune_backups(cfg)
    return stamp, manifest


def prune_backups(cfg):
    root = backup_root(cfg)
    if not root.exists():
        return
    items = sorted([d for d in root.iterdir() if d.is_dir()], reverse=True)
    for d in items[KEEP_BACKUPS:]:
        shutil.rmtree(d, ignore_errors=True)
        oc.audit(COMPONENT, "backup_prune", "ok", backup_id=d.name)


def find_backup(cfg, backup_id):
    bdir = backup_root(cfg) / str(backup_id)
    if not bdir.is_dir() or not (bdir / "manifest.json").exists():
        return None
    return bdir


def verify_backup(bdir):
    man = oc.read_json(bdir / "manifest.json", {}) or {}
    arc = Path(man.get("archive", ""))
    if not arc.exists():
        return False, "arquivo de backup ausente"
    if oc.sha256_file(arc) != man.get("archive_sha256"):
        return False, "checksum do backup não confere"
    return True, "ok"


# ------------------------------------------------------------------ serviços
def services(cfg):
    return list(cfg["siem"].get("services") or [])


def stop_services(cfg):
    svcs = services(cfg)
    if not svcs:
        return {"rc": 0, "out": "sem serviços", "err": ""}
    return oc.run(["systemctl", "stop"] + svcs, timeout=300)


def start_services(cfg):
    svcs = services(cfg)
    if not svcs:
        return {"rc": 0, "out": "sem serviços", "err": ""}
    return oc.run(["systemctl", "start"] + svcs, timeout=300)


def active_services(cfg):
    out = {}
    for s in services(cfg):
        out[s] = oc.run(["systemctl", "is-active", s], timeout=30)["out"].strip()
    return out


# ------------------------------------------------------------------ testes
def http_get(url, timeout=10):
    try:
        with urllib.request.urlopen(url, timeout=timeout) as resp:
            return resp.status, resp.read(2048).decode("utf-8", "replace")
    except urllib.error.HTTPError as exc:
        return exc.code, ""
    except Exception as exc:
        return 0, str(exc)


def health_check(cfg, retries=12, delay=5):
    url = cfg["siem"].get("health_url") or ""
    expect = int(cfg["siem"].get("health_expect_status", 200))
    if not url:
        return True, {"skipped": "health_url não configurada"}
    last = {}
    for attempt in range(1, retries + 1):
        status, body = http_get(url)
        last = {"attempt": attempt, "status": status, "expect": expect}
        if status == expect:
            return True, last
        if attempt < retries:
            time.sleep(delay)
    return False, last


def smoke_tests(cfg):
    results = []
    ok_all = True
    for t in cfg["siem"].get("smoke_tests") or []:
        name = t.get("name", "teste")
        kind = t.get("type", "command")
        if kind == "http":
            status, body = http_get(t.get("url", ""))
            expect = int(t.get("expect_status", 200))
            ok = status == expect
            results.append({"name": name, "type": "http", "ok": ok, "status": status,
                            "expect": expect})
        elif kind == "command":
            r = oc.run(t.get("command") or [], timeout=int(t.get("timeout", 120)))
            ok = r["rc"] == int(t.get("expect_rc", 0))
            results.append({"name": name, "type": "command", "ok": ok, "rc": r["rc"],
                            "stderr": r["err"][-400:]})
        else:
            ok = False
            results.append({"name": name, "type": kind, "ok": False,
                            "detail": "tipo de teste desconhecido"})
        if not ok:
            ok_all = False
    return ok_all, results


# ------------------------------------------------------------------ aplicação
def apply_update(cfg, sha):
    work = repo_dir(cfg)
    ref = cfg["siem"].get("ref", "main")
    out = {}
    hooks = cfg["siem"].get("pre_update_hook") or []
    for h in hooks:
        out["pre_hook"] = oc.run_shell(h, timeout=600)

    o = git(["checkout", "--force", "-B", ref, f"origin/{ref}"], work, timeout=300)
    out["checkout"] = o
    if o["rc"] != 0:
        return False, out
    for step in ("pre-pull", None):
        pass

    # sincroniza o conteúdo versionado para o diretório de instalação
    inst = Path(cfg["siem"]["install_dir"])
    rs = oc.run(["rsync", "-a", "--delete",
                 "--exclude", ".git/", "--exclude", "data/", "--exclude", "logs/",
                 f"{work}/", f"{inst}/"], timeout=1800)
    out["rsync"] = rs
    if rs["rc"] != 0:
        return False, out

    mig = cfg["siem"].get("migrate_command") or []
    if mig:
        m = oc.run(mig, timeout=3600, cwd=str(inst))
        out["migrate"] = m
        if m["rc"] != 0:
            return False, out

    for h in cfg["siem"].get("post_update_hook") or []:
        out["post_hook"] = oc.run_shell(h, timeout=600)

    return True, out


# ------------------------------------------------------------------ rollback
def rollback(cfg, backup_id, real=True):
    """Restaura um backup verificado e valida o serviço. Sempre auditado."""
    bdir = find_backup(cfg, backup_id)
    if not bdir:
        return {"ok": False, "detail": f"backup '{backup_id}' não encontrado"}
    ok, why = verify_backup(bdir)
    if not ok:
        return {"ok": False, "detail": f"backup inválido: {why}"}

    man = oc.read_json(bdir / "manifest.json", {}) or {}
    if not real:
        oc.audit(COMPONENT, "rollback", "dry_run", backup_id=backup_id)
        return {"ok": True, "detail": "simulação de rollback",
                "backup_id": backup_id, "paths": man.get("paths")}

    oc.audit(COMPONENT, "rollback", "start", backup_id=backup_id)
    stop_services(cfg)

    tmp = Path(tempfile.mkdtemp(prefix="ori-rb-"))
    info = {"backup_id": backup_id, "ok": False}
    try:
        with tarfile.open(man["archive"], "r:gz") as tar:
            tar.extractall(tmp)
        for p in man.get("paths", []):
            src = tmp / str(p).lstrip("/")
            dst = Path(p)
            if not src.exists():
                continue
            if dst.exists():
                old = dst.with_name(dst.name + ".pre-rollback")
                if old.exists():
                    shutil.rmtree(old, ignore_errors=True)
                shutil.move(str(dst), str(old))
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.move(str(src), str(dst))
        start_services(cfg)
        hok, hdetail = health_check(cfg)
        info.update(ok=hok, health=hdetail,
                    services=active_services(cfg),
                    version=installed_version(cfg))
    except Exception as exc:
        info["detail"] = str(exc)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)

    oc.audit(COMPONENT, "rollback", "ok" if info["ok"] else "error",
             backup_id=backup_id, health=info.get("health"))
    if not info["ok"]:
        oc.notify(cfg, "[ORI] Rollback do SIEM falhou",
                  json.dumps(info, ensure_ascii=False, default=str),
                  severity="critical", component=COMPONENT)
    return info


# ------------------------------------------------------------------ relatório
def write_report(payload):
    d = oc.STATE_DIR / "reports"
    d.mkdir(parents=True, exist_ok=True)
    name = "siem-" + time.strftime("%Y%m%dT%H%M%S", time.gmtime()) + ".json"
    p = d / name
    oc.write_json_atomic(p, payload)
    return str(p)


def main():
    ap = argparse.ArgumentParser(description="Atualização do SIEM (ORI)")
    ap.add_argument("--apply", action="store_true",
                    help="execução real (exige mode=enforce)")
    ap.add_argument("--check-only", action="store_true", help="apenas verifica versão")
    ap.add_argument("--ignore-window", action="store_true")
    ap.add_argument("--list-backups", action="store_true")
    ap.add_argument("--rollback", metavar="BACKUP_ID", help="restaura um backup")
    args = ap.parse_args()

    cfg = oc.load_config()
    oc.ensure_dirs()

    if args.list_backups:
        root = backup_root(cfg)
        ids = sorted([d.name for d in root.iterdir() if d.is_dir()], reverse=True) \
            if root.exists() else []
        print(json.dumps({"backups": ids}, indent=2))
        return 0

    real = bool(args.apply and cfg.get("mode") == "enforce")
    result = {"component": COMPONENT, "ts": oc.iso(), "site": cfg.get("site"),
              "mode": cfg.get("mode"), "real": real}

    if args.rollback:
        result["rollback"] = rollback(cfg, args.rollback, real=real)
        result["status"] = "rollback_ok" if result["rollback"]["ok"] else "rollback_erro"
        result["report_file"] = write_report(result)
        print(json.dumps(result, ensure_ascii=False, indent=2, default=str))
        return 0 if result["rollback"]["ok"] else 1

    if not args.ignore_window and not args.check_only:
        ok, why = oc.in_window(cfg, "siem")
        if not ok:
            result.update(status="fora_da_janela", detail=why)
            oc.audit(COMPONENT, "run", "skipped_window", detail=why)
            print(json.dumps(result, ensure_ascii=False, indent=2))
            return 0

    cur = installed_version(cfg)
    result["versao_instalada"] = cur

    ok, sha, detail = sync_repo(cfg)
    if not ok:
        result.update(status="erro", detail=detail)
        oc.audit(COMPONENT, "sync_repo", "error", detail=detail)
        oc.notify(cfg, "[ORI] Falha ao consultar o repositório do SIEM", detail,
                  severity="error", component=COMPONENT)
        result["report_file"] = write_report(result)
        print(json.dumps(result, ensure_ascii=False, indent=2))
        return 1

    new = remote_version(cfg, sha)
    kind = classify(cur, new)
    result.update(versao_disponivel=new, commit=sha, tipo=kind)

    if kind == "same":
        result.update(status="atualizado", detail="já na versão disponível")
        oc.audit(COMPONENT, "check", "noop", versao=cur, commit=sha)
        result["report_file"] = write_report(result)
        print(json.dumps(result, ensure_ascii=False, indent=2))
        return 0

    # governança: versão maior e reinício de serviço exigem aprovação humana
    restart_needed = bool(services(cfg)) and bool(cfg["siem"].get("restart_requires_approval", True))
    payload = {"from": cur, "to": new, "commit": sha, "kind": kind,
               "restart": restart_needed}
    need_approval = kind == "major" or restart_needed
    if need_approval:
        st, rec = oc.approval_status(cfg, COMPONENT, "update", payload)
        if st != "approved":
            if st in ("none", "expired", "denied"):
                rec = oc.request_approval(
                    cfg, COMPONENT, "update",
                    f"Atualização do SIEM {cur} -> {new} ({kind}); "
                    f"reinício de serviço: {restart_needed}",
                    payload=payload,
                )
                st = "pending"
            result.update(status="aguardando_aprovacao", approval_id=rec["id"],
                          approval_status=st, detail=rec.get("reason"))
            oc.audit(COMPONENT, "update", "awaiting_approval",
                     approval_id=rec["id"], payload=payload)
            result["report_file"] = write_report(result)
            print(json.dumps(result, ensure_ascii=False, indent=2))
            return 0

    if args.check_only or not real:
        result.update(status="simulacao",
                      detail="dry-run: backup, aplicação, testes e rollback não executados",
                      plano={"backup_paths": cfg["siem"].get("backup_paths"),
                             "servicos": services(cfg),
                             "migracao": cfg["siem"].get("migrate_command"),
                             "testes": [t.get("name") for t in cfg["siem"].get("smoke_tests") or []]})
        oc.audit(COMPONENT, "update", "dry_run", payload=payload)
        result["report_file"] = write_report(result)
        print(json.dumps(result, ensure_ascii=False, indent=2))
        return 0

    # ------------------------- execução real
    oc.audit(COMPONENT, "update", "start", payload=payload)
    backup_id, man = create_backup(cfg, cur)
    if not backup_id:
        result.update(status="erro", detail=f"backup não criado: {man}")
        oc.notify(cfg, "[ORI] Atualização do SIEM abortada: backup falhou", str(man),
                  severity="error", component=COMPONENT)
        result["report_file"] = write_report(result)
        print(json.dumps(result, ensure_ascii=False, indent=2))
        return 1
    result["backup_id"] = backup_id

    applied, steps = apply_update(cfg, sha)
    stop_services(cfg)
    start_services(cfg)
    result["servicos"] = active_services(cfg)

    smoke_ok, smoke = smoke_tests(cfg)
    health_ok, health = health_check(cfg)
    result.update(smoke=smoke, health=health,
                  smoke_ok=smoke_ok, health_ok=health_ok)

    success = applied and smoke_ok and health_ok
    if success:
        result.update(status="ok", versao_instalada=installed_version(cfg))
        oc.audit(COMPONENT, "update", "ok", from_=cur, to=new, backup_id=backup_id)
        oc.notify(cfg, f"[ORI] SIEM atualizado {cur} -> {new}",
                  json.dumps({"commit": sha, "backup": backup_id,
                              "testes": smoke}, ensure_ascii=False),
                  severity="info", component=COMPONENT)
    else:
        # ROLLBACK automático: contenção não aguarda aprovação (registrado e alertado)
        rb = rollback(cfg, backup_id, real=True)
        result.update(status="rollback", rollback=rb,
                      detail="falha após aplicação; rollback automático executado")
        oc.audit(COMPONENT, "update", "rolled_back", from_=cur, to=new,
                 backup_id=backup_id, rollback_ok=rb.get("ok"))
        oc.notify(cfg, "[ORI] SIEM revertido automaticamente",
                  json.dumps({"de": new, "para": cur, "motivo":
                              {"applied": applied, "smoke_ok": smoke_ok,
                               "health_ok": health_ok}, "rollback": rb},
                             ensure_ascii=False, default=str),
                  severity="critical", component=COMPONENT)
        if rb.get("ok"):
            if need_approval:
                pass
            oc.consume_approval(result.get("approval_id") or
                                (oc.approval_status(cfg, COMPONENT, "update", payload)[1] or {}).get("id", ""),
                                "rollback executado")

    oc.consume_approval(
        (oc.approval_status(cfg, COMPONENT, "update", payload)[1] or {}).get("id", ""),
        "atualização concluída" if success else "atualização revertida")

    result["report_file"] = write_report(result)
    print(json.dumps(result, ensure_ascii=False, indent=2, default=str))
    return 0 if success else 2


if __name__ == "__main__":
    sys.exit(main())