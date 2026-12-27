#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""ORI SIEM · Atualização das bases de inteligência (CVE/NVD, KEV, EPSS),
regras de detecção e IOCs/CTI — com proveniência, data e versão de cada base,
cruzamento automático com o inventário e alerta priorizado.

Somente biblioteca padrão. Dry-run por padrão.
"""
from __future__ import annotations

import argparse
import csv
import datetime as dt
import gzip
import hashlib
import io
import json
import os
import re
import shutil
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "lib"))
import ori_common as oc  # noqa: E402

COMPONENT = "intel"
USER_AGENT = "ORI-SIEM-Updater/1.0"
SEEN_LIMIT = 200000

RE_IPV4 = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
RE_DOMAIN = re.compile(r"\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}\b", re.I)
RE_SHA256 = re.compile(r"\b[a-fA-F0-9]{64}\b")
RE_URL = re.compile(r"https?://[^\s\"'<>\]\)]+")


# ------------------------------------------------------------------ HTTP
def http_get(url, headers=None, timeout=180):
    h = {"User-Agent": USER_AGENT, "Accept": "*/*"}
    if headers:
        h.update(headers)
    req = urllib.request.Request(url, headers=h, method="GET")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return {"ok": True, "status": getattr(r, "status", 200), "body": r.read()}
    except urllib.error.HTTPError as exc:
        return {"ok": False, "status": exc.code, "error": f"HTTP {exc.code}", "body": b""}
    except Exception as exc:
        return {"ok": False, "status": 0, "error": str(exc), "body": b""}


def sha256_bytes(b):
    return hashlib.sha256(b).hexdigest()


# ------------------------------------------------------------------ versões
def _tokens(v):
    v = re.sub(r"[^0-9A-Za-z.+~_-]+", ".", str(v or "")).strip(".")
    return [t for t in re.split(r"[.\-_+~]", v.lower()) if t]


def vcmp(a, b):
    ta, tb = _tokens(a), _tokens(b)
    for i in range(max(len(ta), len(tb))):
        xa = ta[i] if i < len(ta) else "0"
        xb = tb[i] if i < len(tb) else "0"
        na, nb = xa.isdigit(), xb.isdigit()
        if na and nb:
            if int(xa) != int(xb):
                return -1 if int(xa) < int(xb) else 1
        elif na != nb:
            return -1 if na else 1
        elif xa != xb:
            return -1 if xa < xb else 1
    return 0


def parse_semver(v):
    p = [int(n) for n in re.findall(r"\d+", str(v or ""))[:3]]
    return p + [0] * (3 - len(p))


# ------------------------------------------------------------------ NVD
def nvd_window(cfg):
    days = int((cfg["intel"]["sources"].get("nvd") or {}).get("window_days", 2))
    end = dt.datetime.now(dt.timezone.utc)
    start = end - dt.timedelta(days=days)
    fmt = lambda m: m.strftime("%Y-%m-%dT%H:%M:%S.000+00:00")  # noqa: E731
    return fmt(start), fmt(end)


def normalize_cve(item):
    c = item.get("cve") or {}
    desc = ""
    for d in c.get("descriptions") or []:
        if d.get("lang") == "en":
            desc = d.get("value") or ""
            break
    if not desc and (c.get("descriptions") or []):
        desc = c["descriptions"][0].get("value") or ""
    cvss, severity = None, None
    metrics = c.get("metrics") or {}
    for key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        arr = metrics.get(key) or []
        if arr:
            m = arr[0]
            d = m.get("cvssData") or {}
            try:
                cvss = float(d.get("baseScore"))
            except Exception:
                cvss = None
            severity = d.get("baseSeverity") or m.get("baseSeverity")
            break
    cpes = []
    for conf in c.get("configurations") or []:
        for node in conf.get("nodes") or []:
            for m in node.get("cpeMatch") or []:
                crit = m.get("criteria") or ""
                parts = crit.split(":")
                cpes.append({
                    "criteria": crit,
                    "vendor": parts[3] if len(parts) > 4 else "",
                    "product": parts[4] if len(parts) > 5 else "",
                    "version": parts[5] if len(parts) > 6 else "*",
                    "vulnerable": bool(m.get("vulnerable", True)),
                    "start_including": m.get("versionStartIncluding"),
                    "start_excluding": m.get("versionStartExcluding"),
                    "end_including": m.get("versionEndIncluding"),
                    "end_excluding": m.get("versionEndExcluding"),
                })
    return {
        "id": c.get("id"),
        "description": (desc or "")[:1500],
        "cvss": cvss,
        "severity": severity,
        "published": c.get("published"),
        "last_modified": c.get("lastModified"),
        "cpes": cpes,
    }


def fetch_nvd(cfg, real, store_dir):
    src = cfg["intel"]["sources"].get("nvd") or {}
    url = src.get("url") or "https://services.nvd.nist.gov/rest/json/cves/2.0"
    key = os.environ.get(src.get("api_key_env", "NVD_API_KEY"))
    headers = {"apiKey": key} if key else {}
    start, end = nvd_window(cfg)
    params = {"lastModStartDate": start, "lastModEndDate": end, "resultsPerPage": 2000}
    collected, timestamp = [], ""
    for _page in range(20):
        res = http_get(f"{url}?{urllib.parse.urlencode(params)}", headers=headers, timeout=240)
        if not res["ok"]:
            return None, {"error": res["error"], "status": res["status"]}
        try:
            data = json.loads(res["body"].decode("utf-8", "replace"))
        except Exception as exc:
            return None, {"error": f"JSON inválido: {exc}"}
        collected.extend(data.get("vulnerabilities") or [])
        timestamp = data.get("timestamp") or timestamp
        total = int(data.get("totalResults") or 0)
        got = int(data.get("resultsPerPage") or len(data.get("vulnerabilities") or []))
        nxt = int(params.get("startIndex", 0)) + max(got, 1)
        if nxt >= total:
            break
        params["startIndex"] = nxt
        time.sleep(1.5)
    norm = [normalize_cve(x) for x in collected]
    norm = [c for c in norm if c.get("id")]
    meta = {
        "source": "nvd", "version": timestamp or end,
        "date": timestamp or end, "window": {"start": start, "end": end},
        "records": len(norm), "url": url, "fetched_at": oc.iso(),
    }
    if real:
        store_dir.mkdir(parents=True, exist_ok=True)
        day = dt.datetime.now(dt.timezone.utc).date().isoformat()
        p = store_dir / f"nvd-{day}.json.gz"
        raw = json.dumps(norm, ensure_ascii=False).encode("utf-8")
        with gzip.open(p, "wb") as f:
            f.write(raw)
        meta.update(path=str(p), sha256=sha256_bytes(raw), bytes=len(raw))
    return norm, meta


# ------------------------------------------------------------------ KEV
def fetch_kev(cfg, real, store_dir):
    src = cfg["intel"]["sources"].get("kev") or {}
    url = src.get("url")
    if not url:
        return None, {"error": "url KEV não configurada"}
    res = http_get(url, timeout=240)
    if not res["ok"]:
        return None, {"error": res["error"], "status": res["status"]}
    try:
        data = json.loads(res["body"].decode("utf-8", "replace"))
    except Exception as exc:
        return None, {"error": f"JSON inválido: {exc}"}
    vulns = data.get("vulnerabilities") or []
    index = {v.get("cveID"): v for v in vulns if v.get("cveID")}
    meta = {
        "source": "kev",
        "version": str(data.get("catalogVersion") or ""),
        "date": str(data.get("dateReleased") or ""),
        "records": len(index), "url": url, "fetched_at": oc.iso(),
        "sha256": sha256_bytes(res["body"]), "bytes": len(res["body"]),
    }
    if real:
        store_dir.mkdir(parents=True, exist_ok=True)
        p = store_dir / "kev.json.gz"
        with gzip.open(p, "wt", encoding="utf-8") as f:
            json.dump({"meta": meta, "vulnerabilities": vulns}, f, ensure_ascii=False)
        meta["path"] = str(p)
    return index, meta


# ------------------------------------------------------------------ EPSS
def fetch_epss(cfg, real, store_dir):
    src = cfg["intel"]["sources"].get("epss") or {}
    url = src.get("csv_url") or "https://epss.cyentia.com/epss_scores-current.csv.gz"
    res = http_get(url, timeout=300)
    if not res["ok"]:
        return None, {"error": res["error"], "status": res["status"]}
    raw = res["body"]
    try:
        text = gzip.decompress(raw).decode("utf-8", "replace")
    except Exception:
        text = raw.decode("utf-8", "replace")
    model, score_date = "", ""
    lines = text.splitlines()
    for line in lines[:6]:
        if line.startswith("#"):
            for part in line.lstrip("#").split(","):
                if part.startswith("model_version:"):
                    model = part.split(":", 1)[1].strip()
                elif part.startswith("score_date:"):
                    score_date = part.split(":", 1)[1].strip()
    body = [l for l in lines if l and not l.startswith("#")]
    scores = {}
    if body:
        for row in csv.DictReader(io.StringIO("\n".join(body))):
            cve = (row.get("cve") or "").strip()
            if not cve:
                continue
            try:
                scores[cve] = float(row.get("epss"))
            except Exception:
                continue
    meta = {
        "source": "epss", "version": model, "date": score_date,
        "records": len(scores), "url": url, "fetched_at": oc.iso(),
        "sha256": sha256_bytes(raw), "bytes": len(raw),
    }
    if real:
        store_dir.mkdir(parents=True, exist_ok=True)
        p = store_dir / "epss.csv.gz"
        p.write_bytes(raw)
        meta["path"] = str(p)
    return scores, meta


# ------------------------------------------------------------------ regras
def rules_repo_dir(cfg):
    return oc.STATE_DIR / "repos" / "ori-rules"


def sync_rules(cfg, real):
    rb = cfg["intel"].get("rules_bundle") or {}
    if not rb.get("enabled"):
        return {"status": "desabilitado"}
    repo, ref = rb.get("repository") or "", rb.get("ref", "main")
    if not repo:
        return {"status": "erro", "detail": "rules_bundle.repository não configurado"}
    work = rules_repo_dir(cfg)
    work.parent.mkdir(parents=True, exist_ok=True)
    if not (work / ".git").exists():
        if work.exists():
            shutil.rmtree(work, ignore_errors=True)
        r = oc.run(["git", "clone", "--no-checkout", "--filter=blob:none", repo, str(work)],
                   timeout=1800)
        if r["rc"] != 0:
            return {"status": "erro", "detail": f"git clone: {r['err'][-400:]}"}
    f = oc.run(["git", "-C", str(work), "fetch", "--prune", "--tags", "origin"], timeout=1200)
    if f["rc"] != 0:
        return {"status": "erro", "detail": f"git fetch: {f['err'][-400:]}"}
    rv = oc.run(["git", "-C", str(work), "rev-parse", f"origin/{ref}"], timeout=120)
    if rv["rc"] != 0:
        return {"status": "erro", "detail": f"ref '{ref}' não encontrada"}
    sha = rv["out"].strip()
    vf = rb.get("version_file", "VERSION")
    vr = oc.run(["git", "-C", str(work), "show", f"{sha}:{vf}"], timeout=120)
    new_version = (vr["out"].strip().splitlines() or ["0.0.0"])[0].strip() if vr["rc"] == 0 else "0.0.0"
    cur_file = work / ".installed_version"
    cur_version = cur_file.read_text(encoding="utf-8").strip() if cur_file.exists() else "0.0.0"
    kind = "same"
    a, b = parse_semver(cur_version), parse_semver(new_version)
    if b != a:
        kind = "major" if b[0] > a[0] else ("minor" if b[:2] > a[:2] else "patch")

    import_cmd = rb.get("import_command") or []
    restart = bool(rb.get("restart_requires_approval", True)) and bool(import_cmd)
    payload = {"from": cur_version, "to": new_version, "commit": sha, "kind": kind,
               "restart": restart}
    need_approval = kind == "major" or restart
    approval_id = None
    if need_approval:
        st, rec = oc.approval_status(cfg, COMPONENT, "rules_update", payload)
        if st != "approved":
            if st in ("none", "expired", "denied"):
                rec = oc.request_approval(
                    cfg, COMPONENT, "rules_update",
                    f"Regras de detecção {cur_version} -> {new_version} ({kind}); "
                    f"recarga do motor: {restart}", payload=payload)
                st = "pending"
            return {"status": "aguardando_aprovacao", "approval_id": rec["id"],
                    "approval_status": st, "from": cur_version, "to": new_version,
                    "kind": kind, "commit": sha}
        approval_id = rec["id"]

    if kind == "same":
        return {"status": "atualizado", "from": cur_version, "to": new_version,
                "commit": sha, "kind": kind}

    if not real:
        return {"status": "simulacao", "from": cur_version, "to": new_version,
                "kind": kind, "commit": sha, "plano": {"import_command": import_cmd}}

    oc.audit(COMPONENT, "rules_update", "start", payload=payload)
    ck = oc.run(["git", "-C", str(work), "checkout", "--force", "-B", ref, f"origin/{ref}"],
                timeout=300)
    if ck["rc"] != 0:
        oc.audit(COMPONENT, "rules_update", "error", detail=ck["err"][-400:])
        return {"status": "erro", "detail": f"checkout: {ck['err'][-400:]}"}
    if import_cmd:
        r = oc.run(import_cmd, timeout=1800, cwd=str(work))
        if r["rc"] != 0:
            oc.audit(COMPONENT, "rules_update", "error", detail=r["err"][-400:])
            oc.notify(cfg, "[ORI] Falha ao importar regras de detecção",
                      r["err"][-1200:], severity="error", component=COMPONENT)
            return {"status": "erro", "detail": f"import: {r['err'][-400:]}"}
    cur_file.write_text(new_version, encoding="utf-8")
    if approval_id:
        oc.consume_approval(approval_id, "regras atualizadas")
    oc.audit(COMPONENT, "rules_update", "ok", from_=cur_version, to=new_version, commit=sha)
    return {"status": "ok", "from": cur_version, "to": new_version, "kind": kind,
            "commit": sha}


# ------------------------------------------------------------------ CTI
def extract_iocs(text):
    ips = {m.group(0) for m in RE_IPV4.finditer(text)
           if not m.group(0).startswith(("10.", "127.", "192.168.", "0."))
           and not re.match(r"^172\.(1[6-9]|2\d|3[01])\.", m.group(0))}
    domains = {m.group(0).lower() for m in RE_DOMAIN.finditer(text)
               if not m.group(0).lower().endswith((".json", ".txt", ".csv", ".gz"))}
    hashes = {m.group(0).lower() for m in RE_SHA256.finditer(text)}
    urls = {m.group(0) for m in RE_URL.finditer(text)}
    return {"ipv4": sorted(ips), "domains": sorted(domains),
            "sha256": sorted(hashes), "urls": sorted(urls)}


def update_cti(cfg, real, store_dir):
    feeds = cfg["intel"].get("cti_feeds") or []
    out = []
    for feed in feeds:
        name = feed.get("name") or "feed"
        url = feed.get("url")
        if not url:
            out.append({"name": name, "status": "erro", "detail": "url ausente"})
            continue
        res = http_get(url, timeout=180)
        if not res["ok"]:
            out.append({"name": name, "status": "erro", "detail": res["error"]})
            continue
        text = res["body"].decode("utf-8", "replace")
        iocs = extract_iocs(text)
        total = sum(len(v) for v in iocs.values())
        prev_file = store_dir / f"cti-{name}.json"
        prev = oc.read_json(prev_file, {}) or {}
        prev_hashes = set(prev.get("iocs", {}).get("sha256", []))
        prev_ips = set(prev.get("iocs", {}).get("ipv4", []))
        prev_domains = set(prev.get("iocs", {}).get("domains", []))
        delta = {
            "sha256": len(set(iocs["sha256"]) - prev_hashes),
            "ipv4": len(set(iocs["ipv4"]) - prev_ips),
            "domains": len(set(iocs["domains"]) - prev_domains),
        }
        rec = {"name": name, "status": "ok", "url": url, "fetched_at": oc.iso(),
               "sha256": sha256_bytes(res["body"]), "bytes": len(res["body"]),
               "total_iocs": total, "novos": delta,
               "versao": feed.get("version") or "", "data": feed.get("date") or ""}
        if real:
            store_dir.mkdir(parents=True, exist_ok=True)
            oc.write_json_atomic(prev_file, {"meta": rec, "iocs": iocs})
            rec["path"] = str(prev_file)
        out.append(rec)
    return out


# ------------------------------------------------------------------ inventário
def load_software(cfg):
    p = Path(cfg["agents"].get("inventory_file") or (oc.ETC_DIR / "inventory.json"))
    data = oc.read_json(p, {}) or {}
    return [s for s in (data.get("software") or []) if s.get("product")]


def product_index(software, cfg):
    aliases = {k.lower(): [x.lower() for x in (v or [])]
               for k, v in (cfg["intel"].get("product_aliases") or {}).items()}
    idx = {}
    for sw in software:
        prod = (sw.get("product") or "").lower()
        names = {prod} | set(aliases.get(prod, []))
        for n in names:
            idx.setdefault(n, []).append(sw)
    return idx


def version_in_range(version, cpe):
    v = str(version or "").strip()
    if not v:
        return False, "sem versão no inventário"
    exact = (cpe.get("version") or "*").strip()
    if exact and exact not in ("*", "-"):
        return vcmp(v, exact) == 0, "versão exata"
    si, se = cpe.get("start_including"), cpe.get("start_excluding")
    ei, ee = cpe.get("end_including"), cpe.get("end_excluding")
    if not any([si, se, ei, ee]):
        return True, "curinga"
    if si and vcmp(v, si) < 0:
        return False, "abaixo do início"
    if se and vcmp(v, se) <= 0:
        return False, "início exclusivo"
    if ei and vcmp(v, ei) > 0:
        return False, "acima do fim"
    if ee and vcmp(v, ee) >= 0:
        return False, "fim exclusivo"
    return True, "faixa"


# ------------------------------------------------------------------ prioridade
def score_of(cvss, epss, kev):
    s = 0.0
    if kev:
        s += 100.0
    if epss:
        s += float(epss) * 40.0
    if cvss:
        s += float(cvss) * 4.0
    return round(s, 2)


def priority_of(score):
    if score >= 100:
        return "critica"
    if score >= 60:
        return "alta"
    if score >= 30:
        return "media"
    return "baixa"


def cross_reference(cves, kev, epss, software, cfg, seen):
    idx = product_index(software, cfg)
    epss_t = float(cfg["intel"].get("epss_threshold", 0.10))
    cvss_t = float(cfg["intel"].get("cvss_threshold", 7.0))
    matches, skipped_seen = [], 0
    for cve in cves:
        cid = cve.get("id")
        is_kev = bool(kev and cid in kev)
        e = (epss or {}).get(cid)
        cvss = cve.get("cvss")
        if cid in seen:
            skipped_seen += 1
            continue
        hits = []
        for cpe in cve.get("cpes") or []:
            if not cpe.get("vulnerable", True):
                continue
            assets = idx.get((cpe.get("product") or "").lower())
            if not assets:
                continue
            for sw in assets:
                ok, how = version_in_range(sw.get("version"), cpe)
                if ok:
                    hits.append({"host": sw.get("host"), "product": sw.get("product"),
                                 "version": sw.get("version"),
                                 "cpe": cpe.get("criteria"), "regra": how})
        if not hits:
            continue
        relevant = is_kev or (cvss is not None and cvss >= cvss_t) or (e is not None and e >= epss_t)
        if not relevant:
            continue
        s = score_of(cvss, e, is_kev)
        matches.append({
            "cve": cid, "prioridade": priority_of(s), "score": s,
            "cvss": cvss, "epss": e, "kev": is_kev,
            "kev_ransomware": bool(kev.get(cid, {}).get("knownRansomwareCampaignUse") == "Known")
            if is_kev else False,
            "publicado": cve.get("published"), "modificado": cve.get("last_modified"),
            "descricao": cve.get("description", "")[:600],
            "ativos": hits,
        })
    matches.sort(key=lambda m: (-m["score"], m["cve"] or ""))
    return matches, skipped_seen


# ------------------------------------------------------------------ proveniência
def write_provenance(store_dir, entries):
    store_dir.mkdir(parents=True, exist_ok=True)
    p = store_dir / "provenance.json"
    prev = oc.read_json(p, {}) or {}
    bases = dict(prev.get("bases") or {})
    bases.update(entries)
    payload = {"updated_at": oc.iso(), "component": COMPONENT, "bases": bases}
    oc.write_json_atomic(p, payload)
    with (store_dir / "provenance-history.jsonl").open("a", encoding="utf-8") as f:
        f.write(json.dumps({"ts": oc.iso(), "bases": entries}, ensure_ascii=False) + "\n")
    return payload


# ------------------------------------------------------------------ alertas
def emit_alerts(cfg, store_dir, matches, real):
    if not matches:
        return {"count": 0, "file": None}
    payload = {"ts": oc.iso(), "component": COMPONENT, "site": cfg.get("site"),
               "total": len(matches), "alertas": matches}
    if not real:
        return {"count": len(matches), "file": None, "simulacao": True}
    adir = store_dir / "alerts"
    adir.mkdir(parents=True, exist_ok=True)
    name = "alerts-" + time.strftime("%Y%m%dT%H%M%S", time.gmtime()) + ".json"
    p = adir / name
    oc.write_json_atomic(p, payload)
    oc.write_json_atomic(adir / "latest.json", payload)
    url = cfg["intel"].get("alert_ingest_url") or ""
    if url:
        try:
            req = urllib.request.Request(
                url, data=json.dumps(payload).encode("utf-8"),
                headers={"Content-Type": "application/json"}, method="POST")
            with urllib.request.urlopen(req, timeout=20) as r:
                r.read()
        except Exception as exc:
            oc.audit(COMPONENT, "alert_ingest", "error", detail=str(exc))
    return {"count": len(matches), "file": str(p)}


def write_report(payload):
    d = oc.STATE_DIR / "reports"
    d.mkdir(parents=True, exist_ok=True)
    p = d / ("intel-" + time.strftime("%Y%m%dT%H%M%S", time.gmtime()) + ".json")
    oc.write_json_atomic(p, payload)
    return str(p)


# ------------------------------------------------------------------ principal
def main():
    ap = argparse.ArgumentParser(description="Atualização das bases de inteligência (ORI SIEM)")
    ap.add_argument("--apply", action="store_true", help="execução real (exige mode=enforce)")
    ap.add_argument("--check-only", action="store_true", help="apenas consulta e simula")
    ap.add_argument("--ignore-window", action="store_true")
    ap.add_argument("--sources", default="nvd,kev,epss", help="bases a atualizar")
    ap.add_argument("--no-rules", action="store_true")
    ap.add_argument("--no-cti", action="store_true")
    ap.add_argument("--all-cves", action="store_true",
                    help="considera também CVEs já vistos em execuções anteriores")
    args = ap.parse_args()

    cfg = oc.load_config()
    oc.ensure_dirs()
    real = bool(args.apply and cfg.get("mode") == "enforce" and not args.check_only)
    store = Path(cfg["intel"].get("data_dir") or "/var/lib/ori-siem/intel")
    result = {"component": COMPONENT, "ts": oc.iso(), "site": cfg.get("site"),
              "mode": cfg.get("mode"), "real": real, "proveniencia": {}, "erros": []}

    if not args.ignore_window and not args.check_only:
        ok, why = oc.in_window(cfg, "intel")
        if not ok:
            result.update(status="fora_da_janela", detail=why)
            oc.audit(COMPONENT, "run", "skipped_window", detail=why)
            print(json.dumps(result, ensure_ascii=False, indent=2))
            return 0

    wanted = {s.strip() for s in args.sources.split(",") if s.strip()}

    cves, kev, epss = [], {}, {}
    if "nvd" in wanted:
        data, meta = fetch_nvd(cfg, real, store / "nvd")
        if data is None:
            result["erros"].append({"base": "nvd", **meta})
        else:
            cves = data
            result["proveniencia"]["nvd"] = meta
    if "kev" in wanted:
        data, meta = fetch_kev(cfg, real, store)
        if data is None:
            result["erros"].append({"base": "kev", **meta})
        else:
            kev = data
            result["proveniencia"]["kev"] = meta
    if "epss" in wanted:
        data, meta = fetch_epss(cfg, real, store)
        if data is None:
            result["erros"].append({"base": "epss", **meta})
        else:
            epss = data
            result["proveniencia"]["epss"] = meta

    if not args.no_rules:
        result["regras"] = sync_rules(cfg, real)
    if not args.no_cti:
        result["cti"] = update_cti(cfg, real, store / "cti")

    # cruzamento com o inventário
    software = load_software(cfg)
    seen_file = store / "seen-cves.json"
    seen_data = oc.read_json(seen_file, {}) or {}
    seen = set(seen_data.get("ids") or [])
    matches, skipped = cross_reference(cves, kev, epss, software, cfg,
                                       set() if args.all_cves else seen)
    result["inventario"] = {"software": len(software), "cves_analisados": len(cves),
                            "cves_ja_vistos": skipped,
                            "correspondencias": len(matches)}
    result["alertas_resumo"] = {
        "critica": sum(1 for m in matches if m["prioridade"] == "critica"),
        "alta": sum(1 for m in matches if m["prioridade"] == "alta"),
        "media": sum(1 for m in matches if m["prioridade"] == "media"),
        "baixa": sum(1 for m in matches if m["prioridade"] == "baixa"),
    }
    result["alertas"] = matches[:50]
    result["alertas_truncados"] = max(0, len(matches) - 50)

    if real:
        ids = list(seen) + [c["id"] for c in cves if c.get("id")]
        oc.write_json_atomic(seen_file, {"updated_at": oc.iso(),
                                         "ids": ids[-SEEN_LIMIT:]})
        if result["proveniencia"]:
            write_provenance(store, result["proveniencia"])
        result["entrega_alertas"] = emit_alerts(cfg, store, matches, real)
    else:
        result["entrega_alertas"] = emit_alerts(cfg, store, matches, False)

    status = "simulacao" if not real else "ok"
    if result["erros"]:
        status = "parcial" if (cves or kev or epss) else "erro"
    result["status"] = status

    oc.audit(COMPONENT, "run", status, proveniencia=result["proveniencia"],
             alertas=result["alertas_resumo"], erros=result["erros"])
    if result["erros"]:
        oc.notify(cfg, "[ORI] Falha na atualização de bases de inteligência",
                  json.dumps(result["erros"], ensure_ascii=False),
                  severity="error", component=COMPONENT)
    if matches:
        top = matches[0]
        oc.notify(cfg, f"[ORI] {len(matches)} CVE(s) afetando o inventário",
                  json.dumps({"top": {"cve": top["cve"], "prioridade": top["prioridade"],
                                      "ativos": len(top["ativos"])},
                              "resumo": result["alertas_resumo"]}, ensure_ascii=False),
                  severity="critical" if result["alertas_resumo"]["critica"] else "warning",
                  component=COMPONENT, data={"alertas": result["alertas"][:10]})

    result["report_file"] = write_report(result)
    print(json.dumps(result, ensure_ascii=False, indent=2, default=str))
    return 0 if status in ("ok", "simulacao") else 1


if __name__ == "__main__":
    sys.exit(main())