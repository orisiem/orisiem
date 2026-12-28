# ori_feeds/governance.py
"""Governança de disco: orçamento total, teto por feed e poda por valor."""
from __future__ import annotations

import math
from dataclasses import dataclass, field

from . import store
from .models import now as _now

DEFAULT_BUDGET_BYTES = 500 * 1024 * 1024  # 500 MB


@dataclass
class FeedUsageRow:
    feed_id: str
    name: str
    count: int
    bytes: int
    cap_bytes: int
    priority: int
    reliability: int
    value_score: int
    share: float

    @property
    def over_cap(self) -> bool:
        return self.cap_bytes > 0 and self.bytes > self.cap_bytes


@dataclass
class GovernanceReport:
    budget_bytes: int
    before_bytes: int = 0
    after_bytes: int = 0
    expired_removed: int = 0
    cap_pruned: dict = field(default_factory=dict)
    feeds_pruned: dict = field(default_factory=dict)
    actions: list = field(default_factory=list)
    usage: list = field(default_factory=list)
    dry_run: bool = False

    @property
    def total_count(self) -> int:
        return sum(u.count for u in self.usage)

    def to_dict(self) -> dict:
        return {
            "budget_bytes": self.budget_bytes,
            "before_bytes": self.before_bytes,
            "after_bytes": self.after_bytes,
            "expired_removed": self.expired_removed,
            "cap_pruned": self.cap_pruned,
            "feeds_pruned": self.feeds_pruned,
            "actions": self.actions,
            "dry_run": self.dry_run,
            "usage": [u.__dict__ for u in self.usage],
        }


def value_score(feed) -> int:
    """Valor do feed para o ORI: prioridade e confiabilidade histórica."""
    return int(feed.priority) * 3 + int(feed.reliability) * 2


def _rows_to_free(usage: store.Usage, bytes_to_free: int) -> int:
    if usage.count <= 0 or bytes_to_free <= 0:
        return 0
    avg = max(1, usage.bytes // usage.count)
    return max(1, int(math.ceil(bytes_to_free / avg)))


def usage_report(conn, feeds: dict, budget_bytes: int) -> list[FeedUsageRow]:
    usage = store.usage_by_feed(conn)
    total = sum(u.bytes for u in usage.values()) or 1
    rows: list[FeedUsageRow] = []
    for feed_id, u in usage.items():
        feed = feeds.get(feed_id)
        rows.append(FeedUsageRow(
            feed_id=feed_id,
            name=getattr(feed, "name", feed_id),
            count=u.count,
            bytes=u.bytes,
            cap_bytes=getattr(feed, "max_bytes", 0),
            priority=getattr(feed, "priority", 3),
            reliability=getattr(feed, "reliability", 3),
            value_score=value_score(feed) if feed else 0,
            share=u.bytes / total,
        ))
    rows.sort(key=lambda r: r.bytes, reverse=True)
    return rows


def enforce_feed_cap(conn, feed, usage: store.Usage | None = None) -> int:
    """Aplica o teto de disco de um feed, removendo o menos valioso primeiro."""
    cap = int(getattr(feed, "max_bytes", 0) or 0)
    if cap <= 0:
        return 0
    u = usage or store.usage_by_feed(conn).get(feed.feed_id)
    if not u or u.bytes <= cap:
        return 0
    return store.delete_feed_oldest(conn, feed.feed_id, _rows_to_free(u, u.bytes - cap))


def enforce_budget(conn, feeds: dict, budget_bytes: int = DEFAULT_BUDGET_BYTES,
                   now: int | None = None, expire_first: bool = True) -> GovernanceReport:
    """Poda completa: TTL -> teto por feed -> orçamento total (menor valor primeiro)."""
    now = _now() if now is None else int(now)
    report = GovernanceReport(budget_bytes=int(budget_bytes),
                              before_bytes=store.total_usage(conn).bytes)

    if expire_first:
        removed = store.expire(conn, now)
        report.expired_removed = removed
        if removed:
            report.actions.append(f"TTL: {removed} indicador(es) expirado(s) removido(s)")

    # 1) teto por feed
    for feed_id, feed in feeds.items():
        pruned = enforce_feed_cap(conn, feed)
        if pruned:
            report.cap_pruned[feed_id] = pruned
            report.actions.append(
                f"teto: {pruned} indicador(es) removido(s) de {feed_id} "
                f"(limite {feed.max_bytes} bytes)")

    # 2) orçamento total — feeds menos valiosos primeiro
    if store.total_usage(conn).bytes > budget_bytes:
        order = sorted(feeds.values(), key=lambda f: (value_score(f), int(f.max_bytes)))
        for feed in order:
            total = store.total_usage(conn)
            if total.bytes <= budget_bytes:
                break
            usage = store.usage_by_feed(conn).get(feed.feed_id)
            if not usage or usage.count == 0:
                continue
            excess = total.bytes - budget_bytes
            pruned = store.delete_feed_oldest(
                conn, feed.feed_id, _rows_to_free(usage, excess))
            if pruned:
                report.feeds_pruned[feed.feed_id] = pruned
                report.actions.append(
                    f"orçamento: {pruned} indicador(es) removido(s) de {feed.feed_id} "
                    f"(valor {value_score(feed)})")

    report.after_bytes = store.total_usage(conn).bytes
    if report.after_bytes > budget_bytes:
        report.actions.append(
            f"aviso: orçamento excedido em {report.after_bytes - budget_bytes} bytes "
            "(feeds de maior valor preservados)")
    report.usage = usage_report(conn, feeds, budget_bytes)
    return report


def preview(conn, feeds: dict, budget_bytes: int = DEFAULT_BUDGET_BYTES) -> GovernanceReport:
    """Simulação sem escrita: mostra o que seria podado."""
    total = store.total_usage(conn)
    usage = usage_report(conn, feeds, budget_bytes)
    actions: list[str] = []
    for row in usage:
        if row.over_cap:
            actions.append(f"teto: {row.feed_id} excede em {row.bytes - row.cap_bytes} bytes")
    if total.bytes > budget_bytes:
        actions.append(f"orçamento excedido em {total.bytes - budget_bytes} bytes")
    return GovernanceReport(budget_bytes=int(budget_bytes),
                            before_bytes=total.bytes, after_bytes=total.bytes,
                            actions=actions, usage=usage, dry_run=True)