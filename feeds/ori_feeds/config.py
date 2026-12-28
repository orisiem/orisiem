# ori_feeds/config.py
"""Configuração do ORI FEEDS (arquivo JSON + variáveis de ambiente)."""
from __future__ import annotations

import json
import os
from dataclasses import dataclass, field, replace

from . import catalog

MB = 1024 * 1024

_KEY_NAMES = (
    ("abuse.ch", "abusech"), ("urlhaus", "abusech"), ("threatfox", "abusech"),
    ("feodo", "abusech"), ("sslbl", "abusech"),
    ("nvd", "nvd"), ("nist", "nvd"),
    ("otx", "otx"), ("alienvault", "otx"),
    ("greynoise", "greynoise"),
    ("phishtank", "phishtank"),
    ("misp", "misp"),
)

_FIELDS = ("db_path", "total_budget_mb", "max_download_mb", "http_timeout", "http_retries",
           "user_agent", "allowlist_file", "allowlist_extra", "enabled_feeds",
           "disabled_feeds", "api_keys", "offline", "spool_dir")


def key_name(feed) -> str:
    hay = f"{feed.feed_id} {feed.org}".lower()
    for needle, name in _KEY_NAMES:
        if needle in hay:
            return name
    return feed.feed_id


@dataclass
class Config:
    db_path: str = "ori_cti.db"
    total_budget_mb: float = 500.0
    max_download_mb: float = 64.0
    http_timeout: float = 30.0
    http_retries: int = 2
    user_agent: str = "ORI-SIEM/1.0 (ORI FEEDS)"
    allowlist_file: str = ""
    allowlist_extra: list = field(default_factory=list)
    enabled_feeds: list = field(default_factory=list)
    disabled_feeds: list = field(default_factory=list)
    api_keys: dict = field(default_factory=dict)
    offline: bool = False
    spool_dir: str = ""

    # -- derivados -------------------------------------------------------
    @property
    def total_budget_bytes(self) -> int:
        return int(float(self.total_budget_mb) * MB)

    @property
    def max_download_bytes(self) -> int:
        return int(float(self.max_download_mb) * MB)

    def api_key(self, feed) -> str:
        if feed.feed_id in self.api_keys:
            return str(self.api_keys[feed.feed_id] or "")
        return str(self.api_keys.get(key_name(feed), "") or "")

    def effective_feeds(self) -> dict:
        out = {}
        for fid, feed in catalog.FEEDS.items():
            enabled = feed.enabled
            if fid in self.disabled_feeds:
                enabled = False
            if fid in self.enabled_feeds:
                enabled = True
            out[fid] = replace(feed, enabled=enabled)
        return out

    # -- carga -----------------------------------------------------------
    @classmethod
    def from_dict(cls, data: dict) -> "Config":
        cfg = cls()
        for k, v in (data or {}).items():
            if k in _FIELDS:
                setattr(cfg, k, v)
        return cfg

    @classmethod
    def load(cls, path: str | None = None) -> "Config":
        data: dict = {}
        path = path or os.environ.get("ORI_FEEDS_CONFIG") or "ori_feeds.json"
        if path and os.path.exists(path):
            try:
                with open(path, "r", encoding="utf-8") as fh:
                    data = json.load(fh)
            except (OSError, json.JSONDecodeError):
                data = {}
        cfg = cls.from_dict(data)
        env = os.environ
        if env.get("ORI_FEEDS_DB"):
            cfg.db_path = env["ORI_FEEDS_DB"]
        if env.get("ORI_FEEDS_BUDGET_MB"):
            try:
                cfg.total_budget_mb = float(env["ORI_FEEDS_BUDGET_MB"])
            except ValueError:
                pass
        if env.get("ORI_FEEDS_MAX_DOWNLOAD_MB"):
            try:
                cfg.max_download_mb = float(env["ORI_FEEDS_MAX_DOWNLOAD_MB"])
            except ValueError:
                pass
        if env.get("ORI_FEEDS_OFFLINE", "").lower() in ("1", "true", "yes"):
            cfg.offline = True
        if env.get("ORI_FEEDS_ALLOWLIST"):
            cfg.allowlist_file = env["ORI_FEEDS_ALLOWLIST"]
        for name in ("ABUSECH", "NVD", "OTX", "GREYNOISE", "PHISHTANK", "MISP"):
            val = env.get(f"ORI_FEEDS_KEY_{name}")
            if val:
                cfg.api_keys[name.lower()] = val
        return cfg

    def to_dict(self) -> dict:
        return {k: getattr(self, k) for k in _FIELDS}