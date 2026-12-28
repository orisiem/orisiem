# ori_feeds/sync.py
"""Orquestrador: coleta incremental, parse, qualidade, upsert e governança."""
from __future__ import annotations

import json
import time
from dataclasses import dataclass, field

from . import connectors, governance, quality, store
from .httpc import FetchError, HttpClient
from .models import now as _now


@dataclass
class FeedRunResult:
    feed_id: str
    status: str = "skipped"          # updated | not_modified | skipped | error
    http_status: int = 0
    fetched_bytes: int = 0
    parsed: int = 0
    inserted: int = 0
    updated: int = 0
    rejected: int = 0
    pruned: int = 0
    duration_ms: int = 0
    message: str = ""

    def to_dict(self) -> dict:
        return self.__dict__.copy()


@dataclass
class SyncReport:
    started_at: int = 0
    finished_at: int = 0
    results: list = field(default_factory=list)
    governance: governance.GovernanceReport | None = None

    @property
    def inserted(self) -> int:
        return sum(r.inserted for r in self.results)

    @property
    def updated(self) -> int:
        return sum(r.updated for r in self.results)

    @property
    def errors(self) -> int:
        return sum(1 for r in self.results if r.status == "error")

    def to_dict(self) -> dict:
        return {
            "started_at": self.started_at,
            "finished_at": self.finished_at,
            "inserted": self.inserted,
            "updated": self.updated,
            "errors": self.errors,
            "results": [r.to_dict() for r in self.results],
            "governance": self.governance.to_dict() if self.governance else None,
        }


def _record_failure(conn, feed_id: str, message: str, now: int) -> None:
    state = store.get_state(conn, feed_id)
    state.last_run_ts = now
    state.last_status = "error"
    state.last_error = message[:500]
    state.consecutive_failures += 1
    store.save_state(conn, state)


def _headers(feed, config) -> dict:
    hdrs = {
        "Accept": "application/json, text/csv, text/plain;q=0.9, */*;q=0.5",
        "Accept-Encoding": "gzip, deflate",
        "User-Agent": config.user_agent,
    }
    if feed.requires_key:
        key = config.api_key(feed)
        if key:
            header = feed.auth_header or "Authorization"
            hdrs[header] = key if header != "Authorization" else f"Bearer {key}"
    return hdrs


def sync_one(conn, feed, config, client, allowlist, now: int, dry_run: bool = False) -> FeedRunResult:
    started = time.time()
    state = store.get_state(conn, feed.feed_id)

    if feed.requires_key and not config.api_key(feed):
        return FeedRunResult(feed.feed_id, "skipped",
                             message=f"credencial ausente (api_keys.{_key_hint(feed)})")

    if feed.fmt == "misp_feed":
        return _sync_misp_feed(conn, feed, config, client, allowlist, now, dry_run, state, started)
    if feed.fmt == "taxii":
        return _sync_taxii(conn, feed, config, client, allowlist, now, dry_run, state, started)

    url = connectors.build_url(feed, state, now)
    res = client.get(url, headers=_headers(feed, config),
                     etag=state.etag or None,
                     last_modified=state.last_modified or None,
                     max_bytes=config.max_download_bytes)

    if res.status == 304 or res.not_modified:
        state.last_run_ts = now
        state.last_status = "not_modified"
        state.consecutive_failures = 0
        state.last_error = ""
        if not dry_run:
            store.save_state(conn, state)
        return FeedRunResult(feed.feed_id, "not_modified", http_status=304,
                             duration_ms=int((time.time() - started) * 1000),
                             message="sem alterações (ETag/If-Modified-Since)")
    if not res.ok:
        raise FetchError(f"HTTP {res.status}")

    return _ingest(conn, feed, res.body, allowlist, now, dry_run, state, started,
                   http_status=res.status, fetched=res.bytes_received,
                   etag=res.etag, last_modified=res.last_modified, cursor=state.cursor)


def _ingest(conn, feed, payload: bytes, allowlist, now: int, dry_run: bool, state,
            started: float, http_status: int = 200, fetched: int = 0,
            etag: str | None = None, last_modified: str | None = None,
            cursor: str | None = None) -> FeedRunResult:
    raws, pstats = connectors.parse_payload(feed, payload)
    items, qstats = quality.prepare_batch(raws, feed, allowlist, now)
    inserted = updated = pruned = 0
    if not dry_run:
        stats = store.upsert_indicators(conn, items, now=now)
        inserted, updated = stats.inserted, stats.updated
        pruned = governance.enforce_feed_cap(conn, feed)
        state.etag = etag or state.etag
        state.last_modified = last_modified or state.last_modified
        state.last_success_ts = now
        state.cursor = cursor if cursor is not None else state.cursor
        store.mark_used(conn, feed.feed_id, now)

    state.last_run_ts = now
    state.last_status = "updated"
    state.last_error = ""
    state.consecutive_failures = 0
    state.bytes_fetched = fetched
    state.last_counts = {
        "parsed": pstats.parsed, "inserted": inserted, "updated": updated,
        "rejected": qstats.invalid + qstats.allowlisted + qstats.bogon + qstats.expired,
        "allowlisted": qstats.allowlisted, "bogon": qstats.bogon, "expired": qstats.expired,
    }
    if not dry_run:
        store.save_state(conn, state)

    return FeedRunResult(
        feed.feed_id, "updated", http_status=http_status, fetched_bytes=fetched,
        parsed=pstats.parsed, inserted=inserted, updated=updated,
        rejected=state.last_counts["rejected"], pruned=pruned,
        duration_ms=int((time.time() - started) * 1000),
    )


def _sync_misp_feed(conn, feed, config, client, allowlist, now, dry_run, state, started):
    spec = feed.parser or {}
    mfc = connectors.MispFeedConnector(feed.url, max_events=int(spec.get("max_events", 40)))
    entries = mfc.manifest(client)
    selected = mfc.select(entries, since=state.last_success_ts, limit=mfc.max_events)
    raws = []
    for entry in selected:
        body = mfc.fetch_event(client, entry)
        if not body:
            continue
        parsed, _ = connectors.parse_misp(feed, body)
        raws.extend(parsed)
    items, qstats = quality.prepare_batch(raws, feed, allowlist, now)
    inserted = updated = pruned = 0
    if not dry_run:
        stats = store.upsert_indicators(conn, items, now=now)
        inserted, updated = stats.inserted, stats.updated
        pruned = governance.enforce_feed_cap(conn, feed)
        state.last_success_ts = now
        store.mark_used(conn, feed.feed_id, now)
    state.last_run_ts = now
    state.last_status = "updated"
    state.last_error = ""
    state.consecutive_failures = 0
    state.last_counts = {"events": len(selected), "parsed": len(raws),
                         "inserted": inserted, "updated": updated}
    if not dry_run:
        store.save_state(conn, state)
    return FeedRunResult(feed.feed_id, "updated", http_status=200, parsed=len(raws),
                         inserted=inserted, updated=updated,
                         rejected=qstats.invalid + qstats.allowlisted + qstats.bogon,
                         pruned=pruned,
                         duration_ms=int((time.time() - started) * 1000),
                         message=f"{len(selected)} evento(s) MISP")


def _sync_taxii(conn, feed, config, client, allowlist, now, dry_run, state, started):
    spec = feed.parser or {}
    taxii = connectors.TaxiiConnector(
        feed.url, collection_id=spec.get("collection_id", ""),
        api_root=spec.get("api_root", ""), token=config.api_key(feed))
    added_after = state.cursor or None
    objects, next_token = taxii.poll(client, added_after=added_after,
                                     limit=int(spec.get("limit", 100)))
    raws, _ = connectors.parse_stix_objects(feed, objects)
    items, qstats = quality.prepare_batch(raws, feed, allowlist, now)
    inserted = updated = pruned = 0
    if not dry_run:
        stats = store.upsert_indicators(conn, items, now=now)
        inserted, updated = stats.inserted, stats.updated
        pruned = governance.enforce_feed_cap(conn, feed)
        state.last_success_ts = now
        state.cursor = next_token or state.cursor
        store.mark_used(conn, feed.feed_id, now)
    state.last_run_ts = now
    state.last_status = "updated"
    state.last_error = ""
    state.consecutive_failures = 0
    state.last_counts = {"objects": len(objects), "inserted": inserted, "updated": updated}
    if not dry_run:
        store.save_state(conn, state)
    return FeedRunResult(feed.feed_id, "updated", http_status=200, parsed=len(raws),
                         inserted=inserted, updated=updated,
                         rejected=qstats.invalid + qstats.allowlisted + qstats.bogon,
                         pruned=pruned,
                         duration_ms=int((time.time() - started) * 1000),
                         message=f"{len(objects)} objeto(s) TAXII")


def _key_hint(feed) -> str:
    from .config import key_name
    return key_name(feed)


def sync_feeds(conn, config, client=None, feed_ids: list | None = None,
               now: int | None = None, dry_run: bool = False) -> SyncReport:
    now = _now() if now is None else int(now)
    report = SyncReport(started_at=now)
    if config.offline:
        report.results.append(FeedRunResult("*", "skipped", message="modo offline"))
        report.governance = governance.preview(conn, config.effective_feeds(),
                                               config.total_budget_bytes)
        report.finished_at = now
        return report

    client = client or HttpClient(timeout=config.http_timeout, retries=config.http_retries,
                                  user_agent=config.user_agent)
    feeds = config.effective_feeds()
    allowlist = quality.build_allowlist(conn, config)
    store.register_sources(conn, feeds.values(), now)

    explicit = bool(feed_ids)
    selected = list(feed_ids) if explicit else [fid for fid, f in feeds.items() if f.enabled]

    for fid in selected:
        feed = feeds.get(fid)
        if feed is None:
            report.results.append(FeedRunResult(fid, "skipped", message="feed desconhecido"))
            continue
        if feed.mode != "pull":
            report.results.append(FeedRunResult(
                fid, "skipped", message=f"modo '{feed.mode}': sem coleta automática"))
            continue
        try:
            report.results.append(sync_one(conn, feed, config, client, allowlist, now, dry_run))
        except Exception as exc:  # um feed nunca derruba o lote
            message = f"{type(exc).__name__}: {exc}"
            report.results.append(FeedRunResult(fid, "error", message=message))
            if not dry_run:
                _record_failure(conn, fid, message, now)

    if dry_run:
        report.governance = governance.preview(conn, feeds, config.total_budget_bytes)
    else:
        report.governance = governance.enforce_budget(
            conn, feeds, config.total_budget_bytes, now=now)
    report.finished_at = int(time.time())
    return report