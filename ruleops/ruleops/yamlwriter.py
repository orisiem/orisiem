"""Emissor YAML deterministico (subconjunto seguro), sem dependencias."""

import re

_PLAIN = re.compile(r"^[A-Za-z0-9_./-]+$")
_NUMBER = re.compile(r"^-?\d+(\.\d+)?$")
_RESERVED = {"true", "false", "null", "yes", "no", "on", "off", "~"}


def _scalar(v):
    if v is True:
        return "true"
    if v is False:
        return "false"
    if v is None:
        return "null"
    if isinstance(v, (int, float)):
        return str(v)
    s = str(v)
    if _PLAIN.match(s) and s.lower() not in _RESERVED and not _NUMBER.match(s):
        return s
    escaped = s.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n")
    return '"%s"' % escaped


def _key(k):
    k = str(k)
    if _PLAIN.match(k) and k.lower() not in _RESERVED:
        return k
    return '"%s"' % k.replace('"', '\\"')


def dump_yaml(obj, indent=0):
    pad = " " * indent
    out = []
    if isinstance(obj, dict):
        for k, v in obj.items():
            key = _key(k)
            if isinstance(v, dict) and v:
                out.append("%s%s:" % (pad, key))
                out.append(dump_yaml(v, indent + 2))
            elif isinstance(v, list) and v:
                out.append("%s%s:" % (pad, key))
                out.append(dump_yaml(v, indent + 2))
            elif isinstance(v, dict):
                out.append("%s%s: {}" % (pad, key))
            elif isinstance(v, list):
                out.append("%s%s: []" % (pad, key))
            else:
                out.append("%s%s: %s" % (pad, key, _scalar(v)))
    elif isinstance(obj, list):
        for item in obj:
            if isinstance(item, dict) and item:
                block = dump_yaml(item, indent + 2).split("\n")
                out.append("%s- %s" % (pad, block[0].lstrip()))
                out.extend(block[1:])
            elif isinstance(item, (dict, list)):
                out.append("%s- %s" % (pad, "{}" if isinstance(item, dict) else "[]"))
            else:
                out.append("%s- %s" % (pad, _scalar(item)))
    else:
        out.append("%s%s" % (pad, _scalar(obj)))
    return "\n".join(out)