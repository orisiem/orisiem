#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""ORI SIEM · Atualização dos perfis/TTPs de grupos APT.

Fonte: catálogo público aberto MITRE ATT&CK (STIX 2.1, Enterprise).
Fluxo: janela -> download do bundle -> extração de grupos e técnicas ->
índice de regras de detecção do ORI -> diff contra snapshot anterior ->
gravação atômica de perfis versionados -> relatório de mudanças + alertas.

Somente biblioteca padrão. Dry-run por padrão.
"""
from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import re
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "lib"))
import ori_common as oc  # noqa: E402

COMPONENT = "apts"
USER_AGENT = "ORI-SIEM-Updater/1.0"
RE_TECH = re.compile(r"\bT\d{4}(?:\.\d{3})?\b")
KEEP_HISTORY = 60


# ------------------------------------------------------------------ HTTP
def http_get(url, timeout=300):
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT,
                                               "Accept": "application/json"},
                                 method="GET")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return True, r.read(), getattr(r, "status", 200)
    except urllib.error.HTTPError as exc:
        return False, b"", exc.code
    except Exception as exc:
        return False, str(exc).encode(), 0


def sha256_bytes(b):
    return hashlib.sha256(b).hexdigest()


# ------------------------------------------------------------------ extração
def ext_id(obj):
    for ref in obj.get("external_references") or []:
        if ref.get("source_name") in ("mitre-attack", "mitre-mobile-attack", "mitre-ics-attack"):
            if ref.get("external_id"):
                return ref["external_id"]
    return None


def parse_bundle(data):
    """Retorna (collection, grupos, tecnicas, relacoes)."""
    objs = data.get("objects") or []
    collection = {}
    groups, techniques, relations = {}, {}, []
    for o in objs:
        t = o.get("type")
        if t == "x-mitre-collection":
            collection = {
                "id": o.get("id"),
                "name": o.get("name") or "MITRE ATT&CK Enterprise",
                "version": str(o.get("x_mitre_version") or ""),
                "created": o.get("created"),
                "modified": o.get("modified"),
            }
        elif t == "intrusion-set":
            gid = ext_id(o)
            if not gid:
                continue
            groups[o.get("id")] = {
                "id": gid,
                "stix_id": o.get("id"),
                "name": o.get("name") or gid,
                "aliases": sorted(set(o.get("aliases") or [])),
                "description": (o.get("description") or "").strip()[:1200],
                "created": o.get("created"),
                "modified": o.get("modified"),
                "revoked": bool(o.get("revoked")),
                "techniques": [],
            }
        elif t == "attack-pattern":
            tid = ext_id(o)
            if not tid:
                continue
            techniques[o.get("id")] = {
                "id": tid,
                "stix_id": o.get("id"),
                "name": o.get("name") or tid,
                "tactics": sorted({p.get("phase_name") for p in
                                   (o.get("kill_chain_phases") or []) if p.get("phase_name")}),
                "revoked": bool(o.get("revoked")),
            }
        elif t == "relationship" and o.get("relationship_type") == "uses":
            relations.append((o.get("source_ref"), o.get("target_ref")))

    for src, dst in relations:
        g = groups.get(src)
        t = techniques.get(dst)
        if not g or not t:
            continue
        if t["revoked"]:
            continue
        if t["id"] not in g["techniques"]:
            g["techniques"].append(t["id"])
    for g in groups.values():
        g["techniques"] = sorted(set(g["techniques"]))
    return collection, groups, techniques, relations


# ------------------------------------------------------------------ regras
def scan_rules(rules_dir, tech_ids):
    """Mapeia técnica -> lista de regras (arquivo relativo) que a referenciam."""
    index, files_scanned, files_read = {}, 0, 0
    root = Path(rules_dir)
    if not root.is_dir():
        return {"index": {}, "arquivos": 0, "erro": f"diretório de regras ausente: {rules_dir}"}
    exts = {".yml", ".yaml", ".json", ".rules", ".txt", ".conf", ".xml", ".md"}
    for p in sorted(root.rglob("*")):
        if not p.is_file() or p.suffix.lower() not in exts:
            continue
        files_scanned += 1
        try:
            if p.stat().st_size > 4 * 1024 * 1024:
                continue
            text = p.read_text(encoding="utf-8", errors="replace")
            files_read += 1
        except Exception:
            continue
        rel = str(p.relative_to(root))
        for tid in set(RE_TECH.findall(text)):
            if tid in tech_ids:
                index.setdefault(tid, []).append(rel)
    for k in index:
        index[k] = sorted(set(index[k]))
    return {"index": index, "arquivos": files_scanned, "arquivos_lidos": files_read, "erro": None}


# ------------------------------------------------------------------ diff
def snapshot_profiles(groups, techniques, rule_index):
    out = {}
    for g in groups.values():
        if g["revoked"] or not g["techniques"]:
            continue
        techs = []
        for tid in g["techniques"]:
            t = techniques.get(next((k for k, v in techniques.items() if v["id"] == tid), ""), {})
            rules = rule_index.get(tid) or []
            techs.append({
                "id": tid,
                "name": t.get("name", tid),
                "tactics": t.get("tactics", []),
                "regras_ori": rules,
                "coberto": bool(rules),
            })
        covered = sum(1 for t in techs if t["coberto"])
        out[g["id"]] = {
            "id": g["id"],
            "name": g["name"],
            "aliases": g["aliases"],
            "description": g["description"],
            "modified": g["modified"],
            "tecnicas": techs,
            "total_tecnicas": len(techs),
            "tecnicas_cobertas": covered,
            "cobertura_pct": round(100.0 * covered / len(techs), 1) if techs else 0.0,
        }
    return out


def diff_profiles(prev, new):
    changes = {"grupos_novos": [], "grupos_removidos": [], "grupos_alterados": [],
               "tecnicas_novas": [], "tecnicas_removidas": [], "detalhe": []}
    pkeys, nkeys = set(prev), set(new)
    for k in sorted(nkeys - pkeys):
        g = new[k]
        changes["grupos_novos"].append({"id": g["id"], "name": g["name"],
                                        "tecnicas": g["total_tecnicas"],
                                        "cobertas": g["tecnicas_cobertas"]})
        changes["detalhe"].append({"grupo": g["id"], "nome": g["name"],
                                   "tipo": "grupo_novo", "tecnicas": g["total_tecnicas"]})
    for k in sorted(pkeys - nkeys):
        changes["grupos_removidos"].append({"id": prev[k]["id"], "name": prev[k]["name"]})
        changes["detalhe"].append({"grupo": prev[k]["id"], "nome": prev[k]["name"],
                                   "tipo": "grupo_removido"})
    for k in sorted(pkeys & nkeys):
        a, b = prev[k], new[k]
        ta = {t["id"] for t in a.get("tecnicas", [])}
        tb = {t["id"] for t in b.get("tecnicas", [])}
        added, removed = sorted(tb - ta), sorted(ta - tb)
        if not added and not removed and a.get("name") == b.get("name") \
                and a.get("aliases") == b.get("aliases"):
            continue
        changes["grupos_alterados"].append({
            "id": b["id"], "name": b["name"],
            "tecnicas_adicionadas": added, "tecnicas_removidas": removed,
            "cobertura_antes": a.get("cobertura_pct"), "cobertura_depois": b.get("cobertura_pct"),
        })
        for tid in added:
            changes["tecnicas_novas"].append({"grupo": b["id"], "nome": b["name"], "tecnica": tid})
        for tid in removed:
            changes["tecnicas_removidas"].append({"grupo": b["id"], "nome": b["name"], "tecnica": tid})
        changes["detalhe"].append({"grupo": b["id"], "nome": b["name"], "tipo": "grupo_alterado",
                                   "adicionadas": added, "removidas": removed})
    return changes


# ------------------------------------------------------------------ histórico
def write_snapshot(data_dir, collection, profiles, changes):
    data_dir.mkdir(parents=True, exist_ok=True)
    meta = {
        "updated_at": oc.iso(),
        "component": COMPONENT,
        "fonte": collection,
        "grupos": len(profiles),
        "tecnicas": len({t["id"] for p in profiles.values() for t in p["tecnicas"]}),
        "tecnicas_cobertas": len({t["id"] for p in profiles.values()
                                  for t in p["tecnicas"] if t["coberto"]}),
        "mudancas": {k: len(v) for k, v in changes.items() if isinstance(v, list)},
    }
    payload = {"meta": meta, "perfis": profiles}
    oc.write_json_atomic(data_dir / "profiles.json", payload)
    with (data_dir / "profiles-history.jsonl").open("a", encoding="utf-8") as f:
        f.write(json.dumps({"ts": oc.iso(), "meta": meta}, ensure_ascii=False) + "\n")
    hist = data_dir / "profiles-history.jsonl"
    if hist.exists():
        lines = hist.read_text(encoding="utf-8").splitlines()
        if len(lines) > KEEP_HISTORY:
            hist.write_text("\n".join(lines[-KEEP_HISTORY:]) + "\n", encoding="utf-8")
    return meta


def write_report(payload):
    d = oc.STATE_DIR / "reports"
    d.mkdir(parents=True, exist_ok=True)
    p = d / ("apts-" + time.strftime("%Y%m%dT%H%M%S", time.gmtime()) + ".json")
    oc.write_json_atomic(p, payload)
    return str(p)


# ------------------------------------------------------------------ principal
def main():
    ap = argparse.ArgumentParser(description="Atualização dos perfis APT (ORI SIEM)")
    ap.add_argument("--apply", action="store_true", help="execução real (exige mode=enforce)")
    ap.add_argument("--check-only", action="store_true", help="consulta e simula sem gravar")
    ap.add_argument("--ignore-window", action="store_true")
    ap.add_argument("--source-url", default=None)
    ap.add_argument("--rules-dir", default=None)
    ap.add_argument("--min-techniques", type=int, default=None)
    args = ap.parse_args()

    cfg = oc.load_config()
    oc.ensure_dirs()
    real = bool(args.apply and cfg.get("mode") == "enforce" and not args.check_only)
    acfg = cfg.get("apts") or {}
    data_dir = Path(acfg.get("data_dir") or "/var/lib/ori-siem/apts")
    rules_dir = args.rules_dir or acfg.get("rules_dir") or "/var/lib/ori-siem/rules"
    url = args.source_url or acfg.get("source_url") or ""
    min_tech = args.min_techniques if args.min_techniques is not None \
        else int(acfg.get("min_techniques_for_profile", 1))

    result = {"component": COMPONENT, "ts": oc.iso(), "site": cfg.get("site"),
              "mode": cfg.get("mode"), "real": real}

    if not args.ignore_window and not args.check_only:
        ok, why = oc.in_window(cfg, "apts")
        if not ok:
            result.update(status="fora_da_janela", detail=why)
            oc.audit(COMPONENT, "run", "skipped_window", detail=why)
            print(json.dumps(result, ensure_ascii=False, indent=2))
            return 0

    if not url:
        result.update(status="erro", detail="apts.source_url não configurada")
        print(json.dumps(result, ensure_ascii=False, indent=2))
        return 1

    ok, raw, status = http_get(url)
    if not ok:
        detail = raw.decode("utf-8", "replace")[:400] if status == 0 else f"HTTP {status}"
        result.update(status="erro", detail=f"falha ao baixar a fonte: {detail}")
        oc.audit(COMPONENT, "download", "error", url=url, detail=detail)
        oc.notify(cfg, "[ORI] Falha ao baixar catálogo público de APT", detail,
                  severity="error", component=COMPONENT)
        result["report_file"] = write_report(result)
        print(json.dumps(result, ensure_ascii=False, indent=2))
        return 1

    try:
        data = json.loads(raw.decode("utf-8", "replace"))
    except Exception as exc:
        result.update(status="erro", detail=f"JSON inválido: {exc}")
        oc.audit(COMPONENT, "download", "error", detail=str(exc))
        print(json.dumps(result, ensure_ascii=False, indent=2))
        return 1

    collection, groups, techniques, _ = parse_bundle(data)
    collection["url"] = url
    collection["sha256"] = sha256_bytes(raw)
    collection["bytes"] = len(raw)
    collection["fetched_at"] = oc.iso()
    result["proveniencia"] = {
        "fonte": collection.get("name"),
        "versao": collection.get("version"),
        "modificado": collection.get("modified"),
        "url": url,
        "sha256": collection["sha256"],
        "bytes": collection["bytes"],
        "coletado_em": collection["fetched_at"],
        "grupos_brutos": len(groups),
        "tecnicas_brutas": len(techniques),
    }

    # índice de regras do ORI (sempre lido do disco)
    rule_scan = scan_rules(rules_dir, set(techniques[t]["id"] for t in techniques))
    rule_index = rule_scan["index"]
    result["regras"] = {"diretorio": rules_dir, "arquivos": rule_scan["arquivos"],
                        "arquivos_lidos": rule_scan.get("arquivos_lidos", 0),
                        "tecnicas_com_regra": len(rule_index), "erro": rule_scan["erro"]}

    profiles = snapshot_profiles(groups, techniques, rule_index)
    profiles = {k: v for k, v in profiles.items() if v["total_tecnicas"] >= min_tech}
    result["perfis_total"] = len(profiles)
    result["tecnicas_mapeadas"] = len({t["id"] for p in profiles.values() for t in p["tecnicas"]})
    result["tecnicas_cobertas"] = len({t["id"] for p in profiles.values()
                                       for t in p["tecnicas"] if t["coberto"]})

    prev_file = data_dir / "profiles.json"
    prev_data = oc.read_json(prev_file, {}) or {}
    prev_profiles = prev_data.get("perfis") or {}
    prev_version = (prev_data.get("meta") or {}).get("fonte", {}).get("version")

    if not prev_profiles:
        result["comparacao"] = {"primeira_execucao": True,
                                "versao_anterior": prev_version,
                                "versao_atual": collection.get("version")}
        changes = {"grupos_novos": [], "grupos_removidos": [], "grupos_alterados": [],
                   "tecnicas_novas": [], "tecnicas_removidas": [], "detalhe": []}
    else:
        if prev_version == collection.get("version") and \
                prev_data.get("meta", {}).get("fonte", {}).get("sha256") == collection["sha256"]:
            result["comparacao"] = {"sem_mudanca": True,
                                    "versao": collection.get("version"),
                                    "sha256": collection["sha256"]}
            changes = None
        else:
            changes = diff_profiles(prev_profiles, profiles)
            result["comparacao"] = {"sem_mudanca": False,
                                    "versao_anterior": prev_version,
                                    "versao_atual": collection.get("version"),
                                    "grupos_novos": len(changes["grupos_novos"]),
                                    "grupos_removidos": len(changes["grupos_removidos"]),
                                    "grupos_alterados": len(changes["grupos_alterados"]),
                                    "tecnicas_novas": len(changes["tecnicas_novas"]),
                                    "tecnicas_removidas": len(changes["tecnicas_removidas"])}

    if changes is not None:
        # alerta de TTPs novas em grupos relevantes, com foco em cobertura
        alertas = []
        for item in changes["tecnicas_novas"]:
            p = profiles.get(item["grupo"]) or {}
            t = next((x for x in p.get("tecnicas", []) if x["id"] == item["tecnica"]), {})
            alertas.append({
                "grupo": item["grupo"], "nome": item["nome"], "tecnica": item["tecnica"],
                "tecnica_nome": t.get("name"), "coberto": t.get("coberto", False),
                "regras_ori": t.get("regras_ori", []),
            })
        result["mudancas"] = {
            "grupos_novos": changes["grupos_novos"][:50],
            "grupos_removidos": changes["grupos_removidos"][:50],
            "grupos_alterados": changes["grupos_alterados"][:50],
            "tecnicas_novas": changes["tecnicas_novas"][:100],
            "tecnicas_removidas": changes["tecnicas_removidas"][:100],
            "truncado": any(len(changes[k]) > lim for k, lim in
                            (("grupos_novos", 50), ("grupos_removidos", 50),
                             ("grupos_alterados", 50), ("tecnicas_novas", 100),
                             ("tecnicas_removidas", 100))),
        }
        result["alertas_ttps_novas"] = alertas[:50]
        result["alertas_ttps_novas_truncados"] = max(0, len(alertas) - 50)

    if not real:
        result.update(status="simulacao",
                      detail="dry-run: perfis não gravados, sem atualização das regras do ORI")
        oc.audit(COMPONENT, "run", "dry_run",
                 proveniencia=result["proveniencia"],
                 mudancas=result.get("comparacao"))
        result["report_file"] = write_report(result)
        print(json.dumps(result, ensure_ascii=False, indent=2, default=str))
        return 0

    if changes is None:
        result.update(status="atualizado",
                      detail="catálogo idêntico ao snapshot instalado; nada a gravar")
        oc.audit(COMPONENT, "run", "noop", versao=collection.get("version"))
        result["report_file"] = write_report(result)
        print(json.dumps(result, ensure_ascii=False, indent=2, default=str))
        return 0

    meta = write_snapshot(data_dir, collection, profiles, changes)
    result["snapshot"] = meta

    # mapeamento técnico -> regras do ORI (índice reutilizável pelo SIEM)
    mapping = {
        "updated_at": oc.iso(),
        "fonte": collection.get("name"),
        "versao": collection.get("version"),
        "tecnicas": {
            tid: {"grupos": sorted(g["id"] for g in profiles.values()
                                   if any(t["id"] == tid for t in g["tecnicas"])),
                  "regras_ori": rule_index.get(tid, [])}
            for tid in sorted({t["id"] for p in profiles.values() for t in p["tecnicas"]})
        },
    }
    oc.write_json_atomic(data_dir / "attack-mapping.json", mapping)
    result["mapeamento"] = {"arquivo": str(data_dir / "attack-mapping.json"),
                            "tecnicas": len(mapping["tecnicas"])}

    result.update(status="ok", detail="perfis APT e mapeamento atualizados")
    oc.audit(COMPONENT, "run", "ok", proveniencia=result["proveniencia"],
             snapshot=meta, mudancas=result.get("comparacao"))

    if changes and (changes["tecnicas_novas"] or changes["grupos_novos"]):
        oc.notify(cfg, "[ORI] Perfis APT atualizados: novas TTPs",
                  json.dumps({"versao": collection.get("version"),
                              "grupos_novos": len(changes["grupos_novos"]),
                              "tecnicas_novas": len(changes["tecnicas_novas"]),
                              "amostra": result["alertas_ttps_novas"][:10]},
                             ensure_ascii=False, default=str),
                  severity="warning", component=COMPONENT,
                  data={"mudancas": result.get("mudancas")})

    result["report_file"] = write_report(result)
    print(json.dumps(result, ensure_ascii=False, indent=2, default=str))
    return 0


if __name__ == "__main__":
    sys.exit(main())