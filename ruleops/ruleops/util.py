"""Utilidades basicas: tempo, hash e JSON canonico."""

import hashlib
import json
from datetime import datetime, timezone


def now():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def sha256(text):
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def jdump(obj):
    return json.dumps(obj, sort_keys=True, ensure_ascii=False,
                      separators=(",", ":"))


def jload(text, default=None):
    if text is None or text == "":
        return default
    return json.loads(text)


def pretty(obj):
    return json.dumps(obj, sort_keys=True, ensure_ascii=False, indent=2)