# ori_feeds/cli.py
"""CLI do ORI FEEDS (argparse, sem dependências)."""
from __future__ import annotations

import argparse
import csv
import json
import sys

from . import catalog, connectors, governance, quality, store, sync
from .config import Config
from .httpc import HttpClient


def _common() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(add_help=False)
    p.add_argument("--db", default=argparse.SUPPRESS)
    p.add_argument("--config", default=argparse.SUPPRESS)
    p.add_argument("--json", action="store_true", default=argparse.SUPPRESS)
    return p


def build_parser() -> argparse.ArgumentParser:
    common = _common()
    p = argparse.ArgumentParser(
        prog="ori-feeds",
        description="ORI FEEDS — catálogo curado e conectores leves de CTI do ORI SIEM",
        parents=[common])
    sub = p.add_subparsers(dest="cmd")

    sub.add_parser("list", parents=[common], help="lista o catálogo de fontes")

    s = sub.add_parser("sync", parents=[common], help="coleta incremental dos feeds")
    s.add_argument("feeds", nargs="*", help="feeds específicos (padrão: habilitados)")
    s.add_argument("--dry-run", action="store_true", help="coleta e valida sem gravar")
    s.add_argument("--force", action="store_true", help="ignora ETag/If-Modified-Since")

    sub.add_parser("usage", parents=[common], help="uso de disco por feed")

    s = sub.add_parser("prune", parents=[common], help="aplica TTL, tetos e orçamento")
    s.add_argument("--budget-mb", type=float, default=None)

    sub.add_parser("expire", parents=[common], help="remove apenas indicadores expirados")

    s = sub.add_parser("lookup", parents=[common], help="proveniência de um indicador")
    s.add_argument("value")
    s.add_argument("--itype", default=None)

    s = sub.add_parser("export", parents=[common], help="exporta indicadores")
    s.add_argument("--feed", default=None)
    s.add_argument("--itype", default=None)
    s.add_argument("--limit", type=int, default=1000)
    s.add_argument("--format", choices=["csv", "json"], default="csv")

    s = sub.add_parser("allowlist", parents=[common], help="gestão da allowlist")
    s.add_argument("action", choices=["list", "add", "remove", "load"])
    s.add_argument("value", nargs="?")

    s = sub.add_parser("validate", parents=[common], help="confere URLs do catálogo (online)")
    s.add_argument("feeds", nargs="*")

    sub.add_parser("sources", parents=[common], help="atribuição/licença registrada")
    sub.add_parser("selftest", parents=[common], help="executa os testes automatizados")
    return p


# --------------------------------------------------------------------------
# formatação
# --------------------------------------------------------------------------
def _table(rows: list[list], headers: list[str]) -> str:
    cols = [headers] + [[str(c) for c in r] for r in rows]
    widths = [max(len(c[i]) for c in cols) for i in range(len(headers))]
    def line(c):
        return "  ".join(c[i].ljust(widths[i]) for i in range(len(headers))).rstrip()
    out = [line(headers), "  ".join("-" * w for w in widths)]
    out.extend(line(c) for c in cols[1:])
    return "\n".join(out)


def _out(args, data, text: str) -> None:
    if getattr(args, "json", False):
        print(json.dumps(data, ensure_ascii=False, indent=2))
    else:
        print(text)


# --------------------------------------------------------------------------
# comandos
# --------------------------------------------------------------------------
def cmd_list(args, cfg, conn) -> int:
    rows = []
    for f in sorted(catalog.FEEDS.values(), key=lambda x: (x.mode, x.feed_id)):
        rows.append([f.feed_id, f.mode, f.fmt, f.category, f.country,
                     "sim" if f.enabled else "não",
                     "sim" if f.requires_key else "não",
                     f"{f.max_bytes // (1024 * 1024)}MB", f.license[:28]])
    data = [{"feed_id": f.feed_id, "mode": f.mode, "fmt": f.fmt, "enabled": f.enabled,
             "requires_key": f.requires_key, "license": f.license, "max_bytes": f.max_bytes}
            for f in catalog.FEEDS.values()]
    _out(args, data, _table(rows, ["feed", "modo", "fmt", "categoria", "país",
                                   "habilitado", "chave", "teto", "licença"]))
    return 0


def cmd_sync(args, cfg, conn) -> int:
    if args.force:
        for fid in (args.feeds or list(cfg.effective_feeds())):
            st = store.get_state(conn, fid)
            st.etag, st.last_modified = "", ""
            store.save_state(conn, st)
    report = sync.sync_feeds(conn, cfg, feed_ids=args.feeds or None, dry_run=args.dry_run)
    rows = [[r.feed_id, r.status, r.http_status, r.fetched_bytes, r.parsed,
             r.inserted, r.updated, r.rejected, r.pruned, r.message[:40]]
            for r in report.results]
    gov = report.governance
    text = _table(rows, ["feed", "status", "http", "bytes", "parse", "novos", "atualiz.",
                         "rejeit.", "podados", "mensagem"])
    text += (f"\n\ntotal: {report.inserted} novos, {report.updated} atualizados, "
             f"{report.errors} erro(s)")
    if gov:
        text += (f"\ndisco: {gov.after_bytes / 1048576:.2f} MB de "
                 f"{gov.budget_bytes / 1048576:.0f} MB · "
                 f"{gov.expired_removed} expirados removidos")
    _out(args, report.to_dict(), text)
    return 1 if report.errors else 0


def cmd_usage(args, cfg, conn) -> int:
    feeds = cfg.effective_feeds()
    rows = governance.usage_report(conn, feeds, cfg.total_budget_bytes)
    total = store.total_usage(conn)
    table = _table(
        [[u.feed_id, u.count, f"{u.bytes / 1048576:.2f}", f"{u.cap_bytes / 1048576:.0f}",
          f"{u.share * 100:.1f}%", u.priority, u.reliability, u.value_score]
         for u in rows],
        ["feed", "indica.", "MB", "teto MB", "share", "prio", "confiab.", "valor"])
    table += (f"\n\ntotal: {total.count} indicadores, "
              f"{total.bytes / 1048576:.2f} MB / {cfg.total_budget_bytes / 1048576:.0f} MB")
    _out(args, {"total": total.__dict__, "usage": [u.__dict__ for u in rows]}, table)
    return 0


def cmd_prune(args, cfg, conn) -> int:
    if args.budget_mb:
        cfg.total_budget_mb = args.budget_mb
    report = governance.enforce_budget(conn, cfg.effective_feeds(), cfg.total_budget_bytes)
    text = (f"antes: {report.before_bytes / 1048576:.2f} MB · "
            f"depois: {report.after_bytes / 1048576:.2f} MB · "
            f"orçamento: {report.budget_bytes / 1048576:.0f} MB")
    if report.actions:
        text += "\n" + "\n".join("  - " + a for a in report.actions)
    _out(args, report.to_dict(), text)
    return 0


def cmd_expire(args, cfg, conn) -> int:
    n = store.expire(conn)
    _out(args, {"removed": n}, f"{n} indicador(es) expirado(s) removido(s)")
    return 0


def cmd_lookup(args, cfg, conn) -> int:
    rows = quality.explain(conn, args.value, args.itype)
    if not rows:
        _out(args, {"found": False}, "indicador não encontrado")
        return 0
    table = _table(
        [[r["feed_id"], r["itype"], r["confidence"], r["severity"], r["source"],
          r["license"][:24], r["tags"][:24]] for r in rows],
        ["feed", "tipo", "conf.", "sev.", "fonte", "licença", "tags"])
    _out(args, {"found": True, "provenance": rows}, table)
    return 0


def cmd_export(args, cfg, conn) -> int:
    rows = store.export_rows(conn, feed_id=args.feed, itype=args.itype, limit=args.limit)
    if args.format == "json":
        print(json.dumps([dict(r) for r in rows], ensure_ascii=False, indent=2))
        return 0
    w = csv.writer(sys.stdout)
    w.writerow(["itype", "value", "feed_id", "confidence", "severity",
                "first_seen", "last_seen", "expires_at", "source", "license", "tags"])
    for r in rows:
        w.writerow([r["itype"], r["value"], r["feed_id"], r["confidence"], r["severity"],
                    r["first_seen"], r["last_seen"], r["expires_at"],
                    r["of_source"], r["of_license"], r["of_tags"]])
    return 0


def cmd_allowlist(args, cfg, conn) -> int:
    if args.action == "add":
        if not args.value:
            print("uso: ori-feeds allowlist add <padrão>", file=sys.stderr)
            return 2
        added = store.allowlist_add(conn, args.value)
        _out(args, {"added": added}, "adicionado" if added else "já existia")
    elif args.action == "remove":
        if not args.value:
            print("uso: ori-feeds allowlist remove <padrão>", file=sys.stderr)
            return 2
        removed = store.allowlist_remove(conn, args.value)
        _out(args, {"removed": removed}, "removido" if removed else "não encontrado")
    elif args.action == "load":
        if not args.value:
            print("uso: ori-feeds allowlist load <arquivo>", file=sys.stderr)
            return 2
        n = 0
        with open(args.value, "r", encoding="utf-8") as fh:
            for line in fh:
                pat = line.split("#", 1)[0].strip()
                if pat and store.allowlist_add(conn, pat, note=f"arquivo {args.value}"):
                    n += 1
        _out(args, {"loaded": n}, f"{n} padrão(ões) carregado(s)")
    else:
        patterns = store.allowlist_patterns(conn)
        _out(args, {"allowlist": patterns},
             "\n".join(patterns) if patterns else "(allowlist vazia)")
    return 0


def cmd_validate(args, cfg, conn) -> int:
    feeds = cfg.effective_feeds()
    ids = args.feeds or [fid for fid, f in feeds.items() if f.enabled]
    client = HttpClient(timeout=cfg.http_timeout, retries=1, user_agent=cfg.user_agent)
    rows, data = [], []
    for fid in ids:
        feed = feeds.get(fid)
        if not feed or feed.mode != "pull":
            continue
        if feed.requires_key and not cfg.api_key(feed):
            rows.append([fid, "sem chave", 0, "-"])
            data.append({"feed_id": fid, "status": "sem chave"})
            continue
        url = connectors.build_url(feed, None)
        try:
            res = client.get(url, headers={"Accept-Encoding": "gzip, deflate"},
                             max_bytes=2 * 1024 * 1024)
            rows.append([fid, str(res.status), res.bytes_received, res.encoding or "-"])
            data.append({"feed_id": fid, "status": res.status,
                         "bytes": res.bytes_received, "encoding": res.encoding})
        except Exception as exc:
            rows.append([fid, "erro", 0, str(exc)[:40]])
            data.append({"feed_id": fid, "status": "erro", "error": str(exc)})
    _out(args, data, _table(rows, ["feed", "status", "bytes", "encoding/erro"]))
    return 0


def cmd_sources(args, cfg, conn) -> int:
    rows = store.sources(conn)
    data = [dict(r) for r in rows]
    table = _table([[r["feed_id"], r["org"][:28], r["license"][:28],
                     "sim" if r["redistribute"] else "não"] for r in rows],
                   ["feed", "organização", "licença", "redistribui"])
    _out(args, data, table if rows else "(nenhuma fonte registrada — rode 'sync')")
    return 0


def cmd_selftest(args, cfg, conn) -> int:
    import unittest
    suite = unittest.defaultTestLoader.discover("tests")
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    return 0 if result.wasSuccessful() else 1


_COMMANDS = {
    "list": cmd_list, "sync": cmd_sync, "usage": cmd_usage, "prune": cmd_prune,
    "expire": cmd_expire, "lookup": cmd_lookup, "export": cmd_export,
    "allowlist": cmd_allowlist, "validate": cmd_validate,
    "sources": cmd_sources, "selftest": cmd_selftest,
}


def main(argv: list | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if not args.cmd:
        parser.print_help()
        return 0
    cfg = Config.load(getattr(args, "config", None))
    if getattr(args, "db", None):
        cfg.db_path = args.db
    conn = store.connect(cfg.db_path)
    store.ensure_schema(conn)
    return _COMMANDS[args.cmd](args, cfg, conn)