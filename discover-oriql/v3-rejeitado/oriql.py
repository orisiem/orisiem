"""ORI QL - motor de consulta do ORI SIEM (modulo unico).

Sintaxe:
    <filtro> [ | <etapa> ]*

Filtro: campo OP valor | campo contains "texto" | exists campo | not exists campo |
        curingas (* ?) | CIDR | texto livre | AND / OR / NOT e parenteses.
Etapas: stats ... [by ...] [limit N]
        top N campo
        timechart [span=..] [limit N] funcao() [as alias] [by campo]
        sort campo | -campo [asc|desc]
        head N

Tempo sempre em UTC (epoch em milissegundos).
"""
import bisect
import ipaddress
import re
from dataclasses import dataclass
from datetime import datetime, timezone

from ori_schema import (
    BOOL, DATETIME, DICT, FIELDS, FIELDS_BY_NAME, FLOAT, HIDDEN_FIELDS, INT, IP,
    SEARCHABLE_FIELDS, STRING, get_field, resolve_field, suggest_field,
)

EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)
MAX_RANGE_MS = 366 * 86400_000
NICE_INTERVALS = (60_000, 300_000, 900_000, 1_800_000, 3_600_000, 7_200_000,
                  21_600_000, 43_200_000, 86_400_000, 604_800_000)
INTERVAL_UNITS = {"s": 1000, "m": 60_000, "h": 3_600_000, "d": 86_400_000, "w": 604_800_000}
AGGS = ("count", "dc", "sum", "avg", "min", "max")
NUMERIC_AGGS = ("sum", "avg", "min", "max")
MAX_BUCKETS = 500
MAX_GROUPS = 5000
DEFAULT_LIMIT = 1000
DATETIME_FIELDS = ("timestamp", "ingest_time")


# ------------------------------------------------------------------ erros
class OriError(Exception):
    pass


class ValidationError(OriError):
    pass


class NotFoundError(OriError):
    pass


class OriQLError(Exception):
    def __init__(self, message, pos=0, text="", hint=""):
        super().__init__(message)
        self.message = message
        self.pos = int(pos or 0)
        self.text = text or ""
        self.hint = hint or ""

    def to_dict(self):
        caret = " " * max(0, min(self.pos, len(self.text))) + "^"
        return {"message": self.message, "hint": self.hint,
                "position": self.pos, "snippet": self.text + "\n" + caret}

    def __str__(self):
        base = self.message
        if self.hint:
            base += " " + self.hint
        if self.text:
            base += "\n" + self.text + "\n" + " " * self.pos + "^"
        return base


# ------------------------------------------------------------------ tempo
def to_epoch_ms(value):
    """Converte para epoch ms em UTC com aritmetica inteira (sem float)."""
    if value is None or isinstance(value, bool):
        raise ValueError("Data/hora invalida: %r" % (value,))
    if isinstance(value, int):
        return value
    if isinstance(value, float):
        return int(value)
    if isinstance(value, datetime):
        dt = value
    else:
        s = str(value).strip()
        if not s:
            raise ValueError("Data/hora vazia.")
        if s[-1] in "Zz":
            s = s[:-1] + "+00:00"
        if " " in s and "T" not in s:
            s = s.replace(" ", "T", 1)
        try:
            dt = datetime.fromisoformat(s)
        except ValueError:
            raise ValueError("Data/hora invalida: %r (use ISO 8601, ex.: 2026-01-02T03:04:05Z)." % (value,))
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    dt = dt.astimezone(timezone.utc)
    delta = dt - EPOCH
    return (delta.days * 86400 + delta.seconds) * 1000 + delta.microseconds // 1000


def from_epoch_ms(ms):
    if ms is None:
        return None
    ms = int(ms)
    dt = datetime.fromtimestamp(ms // 1000, tz=timezone.utc)
    return dt.strftime("%Y-%m-%dT%H:%M:%S") + ".%03dZ" % (ms % 1000)


def to_ms(value):
    if value is None or isinstance(value, bool):
        raise ValueError("Data/hora invalida: %r" % (value,))
    if isinstance(value, int):
        return value
    if isinstance(value, float):
        return int(value)
    return to_epoch_ms(value)


def validate_time_range(start_ms, end_ms):
    if start_ms is None or end_ms is None:
        raise ValueError("Informe o intervalo de tempo (from e to).")
    try:
        start_ms = to_ms(start_ms)
        end_ms = to_ms(end_ms)
    except ValueError:
        raise ValueError("Intervalo de tempo invalido: use epoch em milissegundos ou ISO 8601 em UTC.")
    if end_ms <= start_ms:
        raise ValueError("O fim do intervalo precisa ser maior que o inicio.")
    if end_ms - start_ms > MAX_RANGE_MS:
        raise ValueError("Intervalo de tempo acima do limite permitido (366 dias).")
    return start_ms, end_ms


def checked_range(start_ms, end_ms):
    try:
        return validate_time_range(start_ms, end_ms)
    except ValueError as exc:
        raise ValidationError(str(exc))


def pick_interval(span_ms, target=60):
    for iv in NICE_INTERVALS:
        if span_ms / iv <= target:
            return iv
    return NICE_INTERVALS[-1]


def parse_interval(text):
    s = str(text or "").strip().lower()
    if not s:
        raise ValueError("Intervalo vazio.")
    unit = s[-1]
    if unit in INTERVAL_UNITS:
        num = s[:-1]
    else:
        unit = "m"
        num = s
    try:
        n = int(num)
    except ValueError:
        raise ValueError("Intervalo invalido '%s'. Use, por exemplo: 1m, 5m, 15m, 1h, 6h, 1d." % text)
    if n <= 0:
        raise ValueError("Intervalo invalido '%s': o valor precisa ser maior que zero." % text)
    return n * INTERVAL_UNITS[unit]


# ------------------------------------------------------------------ eventos
def build_text(ev):
    parts = []
    for fname in SEARCHABLE_FIELDS:
        v = ev.get(fname)
        if v is not None:
            parts.append(str(v))
    attrs = ev.get("attributes")
    if isinstance(attrs, dict):
        for k in sorted(attrs):
            parts.append("%s=%s" % (k, attrs[k]))
    return " ".join(parts).casefold()


def event_timestamp(ev):
    if not isinstance(ev, dict):
        return None
    ts = ev.get("timestamp")
    if ts is None or isinstance(ts, bool):
        return None
    if isinstance(ts, (int, float)):
        return int(ts)
    try:
        return to_epoch_ms(ts)
    except ValueError:
        return None


def normalize_event(tenant_id, event):
    if not tenant_id:
        raise ValueError("tenant_id e obrigatorio.")
    ev = dict(event)
    ev["tenant_id"] = tenant_id
    if not ev.get("event_id"):
        raise ValueError("event_id e obrigatorio.")
    for fname in DATETIME_FIELDS:
        if ev.get(fname) is not None:
            ev[fname] = to_epoch_ms(ev[fname])
    if ev.get("timestamp") is None:
        raise ValueError("timestamp e obrigatorio.")
    if ev.get("ingest_time") is None:
        ev["ingest_time"] = ev["timestamp"]
    ev["_text"] = build_text(ev)
    return ev


def ensure_event(ev):
    """Normaliza de forma leve (so copia quando precisa): timestamp em ms e _text."""
    ts = ev.get("timestamp")
    numeric = isinstance(ts, (int, float)) and not isinstance(ts, bool)
    if numeric and "_text" in ev and "event_id" in ev:
        return ev
    out = dict(ev)
    if not numeric:
        try:
            out["timestamp"] = to_epoch_ms(ts)
        except ValueError:
            out["timestamp"] = None
    it = out.get("ingest_time")
    if it is not None and (not isinstance(it, (int, float)) or isinstance(it, bool)):
        try:
            out["ingest_time"] = to_epoch_ms(it)
        except ValueError:
            out["ingest_time"] = out.get("timestamp")
    if out.get("ingest_time") is None:
        out["ingest_time"] = out.get("timestamp")
    if "_text" not in out:
        out["_text"] = build_text(out)
    if "event_id" not in out:
        out["event_id"] = None
    return out


def format_event(event, fields=None):
    keys = list(fields) if fields else list(event.keys())
    out = {}
    for k in keys:
        if k in HIDDEN_FIELDS:
            continue
        v = event.get(k)
        f = get_field(k)
        if v is not None and f is not None and f.type == DATETIME:
            try:
                v = from_epoch_ms(v)
            except (TypeError, ValueError):
                pass
        out[k] = v
    return out


def csv_value(v):
    if v is None:
        return ""
    if isinstance(v, (dict, list)):
        import json
        return json.dumps(v, ensure_ascii=False, sort_keys=True)
    return v


class EventStore:
    """Armazenamento em memoria. Toda leitura exige tenant_id."""

    def __init__(self):
        self._by_tenant = {}
        self._ids = {}

    def index(self, tenant_id, events):
        if not tenant_id:
            raise ValueError("tenant_id e obrigatorio.")
        rows = [normalize_event(tenant_id, e) for e in events]
        bucket = self._by_tenant.setdefault(tenant_id, {"ts": [], "events": []})
        ids = self._ids.setdefault(tenant_id, {})
        bucket["events"].extend(rows)
        bucket["events"].sort(key=lambda e: e["timestamp"])
        bucket["ts"] = [e["timestamp"] for e in bucket["events"]]
        for e in rows:
            ids[e["event_id"]] = e
        return len(rows)

    def add(self, tenant_id, event):
        return self.index(tenant_id, [event])

    def count(self, tenant_id):
        return len(self._by_tenant.get(tenant_id, {}).get("events", ()))

    def tenant_ids(self):
        return sorted(self._by_tenant)

    def scan(self, tenant_id, start_ms, end_ms, predicate=None):
        if not tenant_id:
            raise ValueError("tenant_id e obrigatorio.")
        bucket = self._by_tenant.get(tenant_id)
        if not bucket:
            return []
        ts = bucket["ts"]
        lo = bisect.bisect_left(ts, start_ms)
        hi = bisect.bisect_left(ts, end_ms)
        events = bucket["events"][lo:hi]
        if predicate is None:
            return list(events)
        return [e for e in events if predicate(e)]

    def get(self, tenant_id, event_id):
        if not tenant_id or not event_id:
            return None
        return self._ids.get(tenant_id, {}).get(event_id)


def scan_store(store, tenant_id, start_ms, end_ms, predicate=None):
    """Leitura tolerante: EventStore, dicionario {tenant: [...]} ou lista de eventos."""
    if not tenant_id:
        raise ValidationError("tenant_id e obrigatorio.")
    if store is None:
        raise ValidationError("Armazenamento de eventos nao informado.")
    raw = None
    scan = getattr(store, "scan", None)
    if callable(scan):
        try:
            raw = scan(tenant_id, start_ms, end_ms, predicate)
        except TypeError:
            raw = scan(tenant_id, start_ms, end_ms)
    elif isinstance(store, dict):
        raw = store.get(tenant_id) or []
    else:
        raw = store
    out = []
    for e in (raw or []):
        ev = ensure_event(e)
        ts = ev.get("timestamp")
        if ts is None or ts < start_ms or ts >= end_ms:
            continue
        if predicate is not None and not predicate(ev):
            continue
        out.append(ev)
    out.sort(key=lambda e: e["timestamp"])
    return out


# ------------------------------------------------------------------ tokens
OPS = ("!=", ">=", "<=", "=", ">", "<")
STOP_CHARS = "()|=<>!,"


@dataclass
class Token:
    kind: str
    value: str
    pos: int


@dataclass
class And:
    children: list


@dataclass
class Or:
    children: list


@dataclass
class Not:
    child: object


@dataclass
class Compare:
    field: str
    op: str
    value: str
    pos: int
    wildcard: bool = False


@dataclass
class Contains:
    field: str
    value: str
    pos: int


@dataclass
class Exists:
    field: str
    pos: int


@dataclass
class FreeText:
    term: str
    pos: int
    wildcard: bool = False


@dataclass
class Agg:
    fn: str
    field: str
    alias: str


@dataclass
class Stats:
    aggs: list
    group_by: list
    limit: int
    pos: int


@dataclass
class Sort:
    field: str
    desc: bool
    pos: int


@dataclass
class Head:
    count: int
    pos: int


@dataclass
class Timechart:
    span: str
    fn: str
    field: str
    alias: str
    split_field: str
    limit: int
    pos: int


def is_number(word):
    try:
        float(word)
        return True
    except (TypeError, ValueError):
        return False


def tokenize(text):
    tokens = []
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        if ch.isspace():
            i += 1
            continue
        if ch == "(":
            tokens.append(Token("LPAREN", "(", i))
            i += 1
            continue
        if ch == ")":
            tokens.append(Token("RPAREN", ")", i))
            i += 1
            continue
        if ch == ",":
            tokens.append(Token("COMMA", ",", i))
            i += 1
            continue
        if ch == "|":
            tokens.append(Token("PIPE", "|", i))
            i += 1
            continue
        if ch in "\"'":
            quote = ch
            j = i + 1
            buf = []
            while j < n and text[j] != quote:
                if text[j] == "\\" and j + 1 < n:
                    buf.append(text[j + 1])
                    j += 2
                else:
                    buf.append(text[j])
                    j += 1
            if j >= n:
                raise OriQLError("Aspas nao fechadas.", pos=i, text=text, hint="Feche a string com %s." % quote)
            tokens.append(Token("STRING", "".join(buf), i))
            i = j + 1
            continue
        matched = False
        for op in OPS:
            if text.startswith(op, i):
                tokens.append(Token("OP", op, i))
                i += len(op)
                matched = True
                break
        if matched:
            continue
        j = i
        while j < n and not text[j].isspace() and text[j] not in STOP_CHARS:
            j += 1
        word = text[i:j]
        if word == "":
            raise OriQLError("Operador '%s' isolado." % ch, pos=i, text=text,
                             hint="Use '!=' para diferente de ou NOT para negar.")
        tokens.append(Token("NUMBER" if is_number(word) else "WORD", word, i))
        i = j
    tokens.append(Token("EOF", "", n))
    return tokens


class Parser:
    def __init__(self, text):
        self.text = text
        self.tokens = tokenize(text)
        self.i = 0

    def peek(self):
        return self.tokens[self.i]

    def next(self):
        t = self.tokens[self.i]
        self.i += 1
        return t

    def is_kw(self, token, *names):
        return token.kind == "WORD" and token.value.lower() in names

    def parse(self):
        node = None
        stages = []
        if self.peek().kind == "PIPE":
            self.next()
            stages.append(self.parse_stage())
        else:
            if self.peek().kind == "EOF":
                raise OriQLError("Consulta vazia.", pos=0, text=self.text)
            node = self.parse_or()
        while self.peek().kind == "PIPE":
            self.next()
            stages.append(self.parse_stage())
        if self.peek().kind != "EOF":
            raise OriQLError("Sintaxe invalida perto de '%s'." % self.peek().value,
                             pos=self.peek().pos, text=self.text)
        return node, stages

    def parse_or(self):
        items = [self.parse_and()]
        while self.is_kw(self.peek(), "or"):
            self.next()
            items.append(self.parse_and())
        return items[0] if len(items) == 1 else Or(items)

    def parse_and(self):
        items = [self.parse_not()]
        while True:
            t = self.peek()
            if self.is_kw(t, "and"):
                self.next()
                items.append(self.parse_not())
                continue
            if t.kind in ("LPAREN", "STRING", "NUMBER"):
                items.append(self.parse_not())
                continue
            if t.kind == "WORD" and t.value.lower() not in ("or", "and"):
                items.append(self.parse_not())
                continue
            break
        return items[0] if len(items) == 1 else And(items)

    def parse_not(self):
        if self.is_kw(self.peek(), "not"):
            self.next()
            return Not(self.parse_not())
        return self.parse_primary()

    def parse_primary(self):
        t = self.peek()
        if t.kind == "LPAREN":
            self.next()
            node = self.parse_or()
            if self.peek().kind != "RPAREN":
                raise OriQLError("Parentese ')' nao fechado.", pos=t.pos, text=self.text)
            self.next()
            return node
        if t.kind == "EOF":
            raise OriQLError("Consulta incompleta: esperado campo, valor ou expressao.", pos=t.pos, text=self.text)
        if t.kind in ("OP", "RPAREN", "PIPE", "COMMA"):
            raise OriQLError("Sintaxe invalida: operador '%s' sem campo a esquerda." % t.value,
                             pos=t.pos, text=self.text,
                             hint="Use campo operador valor, por exemplo: severity = high")
        if self.is_kw(t, "exists"):
            self.next()
            f = self.next()
            if f.kind != "WORD":
                raise OriQLError("Esperado nome de campo apos 'exists'.", pos=f.pos, text=self.text)
            return Exists(f.value, t.pos)
        if t.kind == "WORD":
            nxt = self.tokens[self.i + 1]
            if nxt.kind == "OP" or self.is_kw(nxt, "contains"):
                field_tok = self.next()
                op_tok = self.next()
                val = self.next()
                if val.kind not in ("WORD", "STRING", "NUMBER"):
                    raise OriQLError("Esperado valor apos '%s'." % op_tok.value, pos=val.pos, text=self.text,
                                     hint="Exemplo: severity = high ou message contains \"falha\"")
                if op_tok.kind == "OP":
                    wc = ("*" in val.value or "?" in val.value)
                    return Compare(field_tok.value, op_tok.value, val.value, field_tok.pos, wildcard=wc)
                return Contains(field_tok.value, val.value, field_tok.pos)
        self.next()
        wc = ("*" in t.value or "?" in t.value)
        return FreeText(t.value, t.pos, wildcard=wc)

    def parse_stage(self):
        t = self.next()
        if t.kind != "WORD":
            raise OriQLError("Esperada funcao de agregacao apos '|'.", pos=t.pos, text=self.text,
                             hint="Exemplos: | stats count() by host  ou  | top 10 severity")
        name = t.value.lower()
        if name == "stats":
            return self.parse_stats(t)
        if name == "top":
            return self.parse_top(t)
        if name == "timechart":
            return self.parse_timechart(t)
        if name == "sort":
            return self.parse_sort(t)
        if name == "head":
            return self.parse_head(t)
        raise OriQLError("Comando desconhecido '%s' apos '|'." % t.value, pos=t.pos, text=self.text,
                         hint="Comandos suportados: stats, top, timechart, sort, head.")

    def parse_top(self, t):
        size = 10
        if self.peek().kind == "NUMBER":
            size = int(float(self.next().value))
        f = self.next()
        if f.kind != "WORD":
            raise OriQLError("Esperado nome de campo apos 'top'.", pos=f.pos, text=self.text,
                             hint="Exemplo: | top 10 severity")
        if self.is_kw(self.peek(), "by"):
            raise OriQLError("'top' nao usa 'by'.", pos=self.peek().pos, text=self.text,
                             hint="Use | top 10 campo")
        return Stats([Agg("count", "*", "count")], [f.value], size, t.pos)

    def parse_sort(self, t):
        f = self.next()
        if f.kind != "WORD":
            raise OriQLError("Esperado nome de campo apos 'sort'.", pos=f.pos, text=self.text,
                             hint="Exemplo: | sort count desc  ou  | sort -count")
        name = f.value
        desc = False
        if name.startswith("-"):
            desc = True
            name = name[1:]
        elif name.startswith("+"):
            name = name[1:]
        if self.is_kw(self.peek(), "asc"):
            self.next()
            desc = False
        elif self.is_kw(self.peek(), "desc"):
            self.next()
            desc = True
        if not name:
            raise OriQLError("Esperado nome de campo apos 'sort'.", pos=f.pos, text=self.text,
                             hint="Exemplo: | sort count desc  ou  | sort -count")
        return Sort(name, desc, t.pos)

    def parse_head(self, t):
        n = self.next()
        if n.kind != "NUMBER":
            raise OriQLError("Esperado numero apos 'head'.", pos=n.pos, text=self.text,
                             hint="Exemplo: | head 10")
        count = int(float(n.value))
        if count < 1:
            raise OriQLError("O 'head' exige um numero maior que zero.", pos=n.pos, text=self.text)
        return Head(count, t.pos)

    def parse_timechart(self, t):
        span = None
        limit = 100
        while self.peek().kind == "WORD" and self.peek().value.lower() in ("span", "limit"):
            kw = self.next().value.lower()
            if self.peek().kind != "OP" or self.peek().value != "=":
                raise OriQLError("Esperado '=' depois de '%s'." % kw, pos=self.peek().pos, text=self.text,
                                 hint="Exemplo: | timechart span=1h count() by severity")
            self.next()
            v = self.next()
            if v.kind not in ("WORD", "STRING", "NUMBER"):
                raise OriQLError("Esperado valor depois de '%s='." % kw, pos=v.pos, text=self.text,
                                 hint="Exemplo: | timechart span=1h count() by severity")
            if kw == "span":
                span = v.value
            else:
                try:
                    limit = int(float(v.value))
                except ValueError:
                    raise OriQLError("Limite invalido em timechart: '%s'." % v.value, pos=v.pos, text=self.text)
        fn_tok = self.next()
        if fn_tok.kind != "WORD":
            raise OriQLError("Esperada funcao de agregacao em timechart.", pos=fn_tok.pos, text=self.text,
                             hint="Exemplo: | timechart span=1h count() by severity")
        fn = fn_tok.value.lower()
        if fn not in AGGS:
            raise OriQLError("Funcao de agregacao desconhecida '%s'." % fn_tok.value, pos=fn_tok.pos,
                             text=self.text, hint="Funcoes: count, dc, sum, avg, min, max.")
        if self.peek().kind != "LPAREN":
            raise OriQLError("Esperada '(' apos '%s'." % fn_tok.value, pos=self.peek().pos, text=self.text)
        self.next()
        arg = "*"
        if self.peek().kind != "RPAREN":
            a = self.next()
            if a.kind not in ("WORD", "STRING", "NUMBER"):
                raise OriQLError("Esperado nome de campo em %s()." % fn, pos=a.pos, text=self.text)
            arg = a.value
        if self.peek().kind != "RPAREN":
            raise OriQLError("Esperado ')' em %s()." % fn, pos=self.peek().pos, text=self.text)
        self.next()
        if fn != "count" and arg == "*":
            raise OriQLError("A funcao %s() exige um campo." % fn, pos=fn_tok.pos, text=self.text)
        alias = None
        if self.is_kw(self.peek(), "as"):
            self.next()
            al = self.next()
            if al.kind != "WORD":
                raise OriQLError("Esperado alias apos 'as'.", pos=al.pos, text=self.text)
            alias = al.value
        split_field = None
        if self.is_kw(self.peek(), "by"):
            self.next()
            f = self.next()
            if f.kind != "WORD":
                raise OriQLError("Esperado nome de campo apos 'by'.", pos=f.pos, text=self.text,
                                 hint="Exemplo: | timechart span=1h count() by severity")
            split_field = f.value
        return Timechart(span, fn, arg, alias, split_field, limit, t.pos)

    def parse_stats(self, t):
        aggs = []
        while True:
            fn = self.next()
            if fn.kind != "WORD":
                raise OriQLError("Esperada funcao de agregacao.", pos=fn.pos, text=self.text,
                                 hint="Funcoes: count, dc, sum, avg, min, max.")
            fname = fn.value.lower()
            if fname not in AGGS:
                raise OriQLError("Funcao de agregacao desconhecida '%s'." % fn.value, pos=fn.pos,
                                 text=self.text, hint="Funcoes: count, dc, sum, avg, min, max.")
            if self.peek().kind != "LPAREN":
                raise OriQLError("Esperada '(' apos '%s'." % fn.value, pos=self.peek().pos, text=self.text)
            self.next()
            if self.peek().kind == "RPAREN":
                arg = "*"
            else:
                a = self.next()
                if a.kind not in ("WORD", "STRING", "NUMBER"):
                    raise OriQLError("Esperado nome de campo em %s()." % fname, pos=a.pos, text=self.text)
                arg = a.value
            if fname != "count" and arg == "*":
                raise OriQLError("A funcao %s() exige um campo." % fname, pos=fn.pos, text=self.text)
            if self.peek().kind != "RPAREN":
                raise OriQLError("Esperado ')' em %s()." % fname, pos=self.peek().pos, text=self.text)
            self.next()
            alias = fname
            if self.is_kw(self.peek(), "as"):
                self.next()
                al = self.next()
                if al.kind != "WORD":
                    raise OriQLError("Esperado alias apos 'as'.", pos=al.pos, text=self.text)
                alias = al.value
            aggs.append(Agg(fname, arg, alias))
            if self.peek().kind == "COMMA":
                self.next()
                continue
            break
        group_by = []
        if self.is_kw(self.peek(), "by"):
            self.next()
            while True:
                f = self.next()
                if f.kind != "WORD":
                    raise OriQLError("Esperado nome de campo apos 'by'.", pos=f.pos, text=self.text,
                                     hint="Exemplo: | stats count() by host")
                group_by.append(f.value)
                if self.peek().kind == "COMMA":
                    self.next()
                    continue
                break
        limit = 100
        if self.is_kw(self.peek(), "limit"):
            self.next()
            n = self.next()
            if n.kind != "NUMBER":
                raise OriQLError("Esperado numero apos 'limit'.", pos=n.pos, text=self.text)
            limit = int(float(n.value))
        return Stats(aggs, group_by, limit, t.pos)


# ------------------------------------------------------------------ compilacao
class Compiled:
    def __init__(self, predicate, pipeline, text):
        self.predicate = predicate
        self.pipeline = pipeline or []
        self.text = text
        self.agg = self.pipeline[0] if self.pipeline and self.pipeline[0].get("type") == "stats" else None

    def matches(self, event):
        return True if self.predicate is None else self.predicate(event)


def _present(v):
    return v is not None and v != ""


def _wildcard_regex(pattern, anchored=False):
    parts = []
    for ch in pattern:
        if ch == "*":
            parts.append(".*")
        elif ch == "?":
            parts.append(".")
        else:
            parts.append(re.escape(ch))
    body = "".join(parts)
    return re.compile(("^" + body + "$") if anchored else body, re.IGNORECASE | re.DOTALL)


def _require_field(name, pos, text):
    f = get_field(name)
    if f is None or f.name == "tenant_id":
        sug = suggest_field(name)
        hint = ("Voce quis dizer '%s'?" % sug) if sug else "Consulte os campos do modelo canonico."
        raise OriQLError("Campo desconhecido '%s'." % name, pos=pos, text=text, hint=hint)
    return f


def _order_pred(name, op, target, text, pos):
    if op not in ("=", "!=", ">", ">=", "<", "<="):
        raise OriQLError("Operador '%s' nao suportado." % op, pos=pos, text=text)

    def fn(ev):
        v = ev.get(name)
        if v is None:
            return False
        try:
            x = float(v)
        except (TypeError, ValueError):
            return False
        if op == "=":
            return x == target
        if op == "!=":
            return x != target
        if op == ">":
            return x > target
        if op == ">=":
            return x >= target
        if op == "<":
            return x < target
        return x <= target

    return fn


def _ip_in(value, target):
    if not _present(value):
        return False
    try:
        addr = ipaddress.ip_address(str(value))
    except ValueError:
        return False
    if isinstance(target, (ipaddress.IPv4Network, ipaddress.IPv6Network)):
        return addr in target
    return addr == target


def _ip_pred(name, op, raw, node, text):
    if op not in ("=", "!="):
        raise OriQLError("O operador '%s' nao se aplica a campo de IP '%s'." % (op, name),
                         pos=node.pos, text=text,
                         hint="Use = ou != ; para faixas use CIDR, ex.: src_ip = 10.0.0.0/8")
    try:
        if "/" in raw:
            net = ipaddress.ip_network(raw, strict=False)
            match = lambda v: _ip_in(v, net)
        else:
            addr = ipaddress.ip_address(raw)
            match = lambda v: _ip_in(v, addr)
    except ValueError:
        raise OriQLError("Endereco IP invalido '%s'." % raw, pos=node.pos, text=text,
                         hint="Exemplos: src_ip = 10.0.0.5 ou src_ip = 10.0.0.0/8")
    if op == "=":
        return lambda ev: match(ev.get(name))
    return lambda ev: _present(ev.get(name)) and not match(ev.get(name))


def _build_compare(node, text):
    f = _require_field(node.field, node.pos, text)
    op = node.op
    raw = node.value
    ftype = f.type
    name = f.name
    if ftype == DATETIME:
        if node.wildcard:
            raise OriQLError("Curinga (* ou ?) nao e permitido em campo de data/hora.",
                             pos=node.pos, text=text)
        try:
            target = to_epoch_ms(raw)
        except ValueError:
            raise OriQLError("Valor de data/hora invalido '%s'." % raw, pos=node.pos, text=text,
                             hint="Use ISO 8601 em UTC, ex.: timestamp >= 2026-01-02T03:04:05Z")
        return _order_pred(name, op, target, text, node.pos)
    if ftype in (INT, FLOAT):
        if node.wildcard:
            raise OriQLError("Curinga (* ou ?) nao e permitido em campo numerico.", pos=node.pos, text=text)
        try:
            target = float(raw)
        except ValueError:
            raise OriQLError("O campo '%s' e numerico e o valor '%s' nao e um numero." % (name, raw),
                             pos=node.pos, text=text, hint="Exemplo: duration_ms > 500")
        return _order_pred(name, op, target, text, node.pos)
    if ftype == IP:
        return _ip_pred(name, op, raw, node, text)
    if ftype == BOOL:
        val = raw.lower() in ("true", "1", "sim", "yes")
        if op == "=":
            return lambda ev: ev.get(name) is not None and bool(ev.get(name)) == val
        if op == "!=":
            return lambda ev: ev.get(name) is not None and bool(ev.get(name)) != val
        raise OriQLError("Operador '%s' nao se aplica ao campo booleano '%s'." % (op, name),
                         pos=node.pos, text=text)
    if op not in ("=", "!="):
        raise OriQLError("O operador '%s' nao se aplica ao campo de texto '%s'." % (op, name),
                         pos=node.pos, text=text, hint="Para texto use =, != ou contains.")
    if node.wildcard:
        rx = _wildcard_regex(raw, anchored=True)
        if op == "=":
            return lambda ev: _present(ev.get(name)) and rx.match(str(ev.get(name))) is not None
        return lambda ev: _present(ev.get(name)) and rx.match(str(ev.get(name))) is None
    needle = raw.casefold()
    if op == "=":
        return lambda ev: _present(ev.get(name)) and str(ev.get(name)).casefold() == needle
    return lambda ev: _present(ev.get(name)) and str(ev.get(name)).casefold() != needle


def _build_contains(node, text):
    f = _require_field(node.field, node.pos, text)
    if f.type not in (STRING, DICT):
        raise OriQLError("O operador 'contains' so se aplica a campos de texto; '%s' e do tipo %s." % (f.name, f.type),
                         pos=node.pos, text=text)
    needle = node.value.casefold()
    if not needle:
        raise OriQLError("O texto de 'contains' nao pode ser vazio.", pos=node.pos, text=text)
    if f.type == DICT:
        def fn(ev):
            attrs = ev.get("attributes")
            if not isinstance(attrs, dict):
                return False
            return any(needle in ("%s=%s" % (k, v)).casefold() for k, v in attrs.items())
        return fn
    return lambda ev: _present(ev.get(f.name)) and needle in str(ev.get(f.name)).casefold()


def _build_exists(node, text):
    f = _require_field(node.field, node.pos, text)
    return lambda ev: _present(ev.get(f.name))


def _build_freetext(node, text):
    term = node.term
    if not term:
        raise OriQLError("Termo de busca vazio.", pos=node.pos, text=text)
    if node.wildcard:
        rx = _wildcard_regex(term, anchored=False)
        return lambda ev: rx.search(ev.get("_text", "")) is not None
    needle = term.casefold()
    return lambda ev: needle in ev.get("_text", "")


def _build_predicate(node, text):
    if isinstance(node, And):
        subs = [_build_predicate(c, text) for c in node.children]
        return lambda ev: all(f(ev) for f in subs)
    if isinstance(node, Or):
        subs = [_build_predicate(c, text) for c in node.children]
        return lambda ev: any(f(ev) for f in subs)
    if isinstance(node, Not):
        sub = _build_predicate(node.child, text)
        return lambda ev: not sub(ev)
    if isinstance(node, Compare):
        return _build_compare(node, text)
    if isinstance(node, Contains):
        return _build_contains(node, text)
    if isinstance(node, Exists):
        return _build_exists(node, text)
    if isinstance(node, FreeText):
        return _build_freetext(node, text)
    raise OriQLError("No de consulta nao suportado.", text=text)


def _build_stats(stage, text):
    aggs = []
    seen = set()
    for a in stage.aggs:
        fn = a.fn
        alias = a.alias or fn
        if alias in seen:
            raise OriQLError("Alias duplicado '%s' na agregacao." % alias, pos=stage.pos, text=text)
        seen.add(alias)
        if fn == "count" and a.field in ("*", "", None):
            aggs.append(("count", None, alias))
            continue
        f = _require_field(a.field, stage.pos, text)
        if fn == "count":
            aggs.append(("count", f.name, alias))
            continue
        if fn == "dc":
            if not f.aggregatable:
                raise OriQLError("O campo '%s' nao pode ser agregado com dc()." % f.name,
                                 pos=stage.pos, text=text)
            aggs.append(("dc", f.name, alias))
            continue
        if fn in NUMERIC_AGGS:
            if f.type not in (INT, FLOAT):
                raise OriQLError("A funcao %s() exige campo numerico; '%s' e do tipo %s." % (fn, f.name, f.type),
                                 pos=stage.pos, text=text)
            aggs.append((fn, f.name, alias))
            continue
        raise OriQLError("Funcao de agregacao nao suportada '%s'." % fn, pos=stage.pos, text=text)
    group_by = []
    for g in stage.group_by:
        f = _require_field(g, stage.pos, text)
        if not f.aggregatable:
            raise OriQLError("O campo '%s' nao pode ser usado em 'by'." % f.name, pos=stage.pos, text=text)
        if f.name not in group_by:
            group_by.append(f.name)
    if not (1 <= int(stage.limit) <= MAX_GROUPS):
        raise OriQLError("O limite da agregacao deve estar entre 1 e %d." % MAX_GROUPS,
                         pos=stage.pos, text=text)
    return {"type": "stats", "aggs": aggs, "group_by": group_by, "limit": int(stage.limit)}


def _build_timechart(stage, text):
    fn = stage.fn
    alias = stage.alias or fn
    field = None
    if not (fn == "count" and stage.field in ("*", "", None)):
        f = _require_field(stage.field, stage.pos, text)
        if fn in NUMERIC_AGGS and f.type not in (INT, FLOAT):
            raise OriQLError("A funcao %s() exige campo numerico; '%s' e do tipo %s." % (fn, f.name, f.type),
                             pos=stage.pos, text=text)
        if fn == "dc" and not f.aggregatable:
            raise OriQLError("O campo '%s' nao pode ser agregado com dc()." % f.name,
                             pos=stage.pos, text=text)
        field = f.name
    split = None
    if stage.split_field:
        sf = _require_field(stage.split_field, stage.pos, text)
        if not sf.aggregatable:
            raise OriQLError("O campo '%s' nao pode ser usado em 'by'." % sf.name, pos=stage.pos, text=text)
        split = sf.name
    iv = None
    if stage.span:
        try:
            iv = parse_interval(stage.span)
        except ValueError as exc:
            raise OriQLError(str(exc), pos=stage.pos, text=text,
                             hint="Exemplo: | timechart span=1h count() by severity")
    if not (1 <= int(stage.limit) <= 100):
        raise OriQLError("O limite do timechart deve estar entre 1 e 100.", pos=stage.pos, text=text)
    return {"type": "timechart", "fn": fn, "field": field, "alias": alias,
            "split_field": split, "interval_ms": iv, "limit": int(stage.limit)}


def _build_sort(stage, text, source, names):
    raw = stage.field
    if source == "events":
        f = _require_field(raw, stage.pos, text)
        if not f.sortable:
            raise OriQLError("O campo '%s' nao permite ordenacao." % f.name, pos=stage.pos, text=text,
                             hint="Use um campo ordenavel do modelo canonico (ex.: timestamp, host, severity).")
        return {"type": "sort", "field": f.name, "desc": bool(stage.desc)}
    if source == "stats":
        for n in (names or []):
            if n.lower() == str(raw).lower():
                return {"type": "sort", "field": n, "desc": bool(stage.desc)}
        raise OriQLError("Campo '%s' nao existe no resultado da etapa anterior." % raw,
                         pos=stage.pos, text=text,
                         hint=("Disponiveis: %s" % ", ".join(names)) if names else "Use um campo do modelo canonico.")
    return {"type": "sort", "field": str(raw), "desc": bool(stage.desc)}


def compile_query(text):
    text = (text or "").strip()
    if not text:
        return Compiled(None, [], "")
    node, stages = Parser(text).parse()
    predicate = _build_predicate(node, text) if node is not None else None
    pipeline = []
    source = "events"
    names = None
    last = len(stages) - 1
    for idx, st in enumerate(stages):
        if isinstance(st, Stats):
            spec = _build_stats(st, text)
            if idx < last:
                spec["limit"] = MAX_GROUPS
            pipeline.append(spec)
            source = "stats"
            names = [a[2] for a in spec["aggs"]] + list(spec["group_by"])
        elif isinstance(st, Timechart):
            spec = _build_timechart(st, text)
            pipeline.append(spec)
            source = "timechart"
            names = None
        elif isinstance(st, Sort):
            pipeline.append(_build_sort(st, text, source, names))
        elif isinstance(st, Head):
            pipeline.append({"type": "head", "count": int(st.count)})
        else:
            raise OriQLError("Etapa de consulta nao suportada.", text=text)
    return Compiled(predicate, pipeline, text)


compile = compile_query


# ------------------------------------------------------------------ execucao
def aggregate(events, spec):
    aggs = spec["aggs"]
    group_by = spec["group_by"]
    groups = {}
    for ev in events:
        key = tuple(ev.get(g) for g in group_by)
        acc = groups.get(key)
        if acc is None:
            acc = {"n": 0, "counts": [0] * len(aggs), "sets": [set() for _ in aggs],
                   "nums": [[] for _ in aggs]}
            groups[key] = acc
        acc["n"] += 1
        for i, (fn, field, alias) in enumerate(aggs):
            if field is None:
                continue
            v = ev.get(field)
            if v is None:
                continue
            if fn == "count":
                acc["counts"][i] += 1
            elif fn == "dc":
                acc["sets"][i].add(v)
            else:
                acc["nums"][i].append(float(v))
    rows = []
    for key, acc in groups.items():
        row = {}
        for g, val in zip(group_by, key):
            row[g] = val
        for i, (fn, field, alias) in enumerate(aggs):
            if fn == "count":
                row[alias] = acc["n"] if field is None else acc["counts"][i]
            elif fn == "dc":
                row[alias] = len(acc["sets"][i])
            else:
                vals = acc["nums"][i]
                if not vals:
                    row[alias] = None
                elif fn == "sum":
                    row[alias] = round(sum(vals), 3)
                elif fn == "avg":
                    row[alias] = round(sum(vals) / len(vals), 3)
                elif fn == "min":
                    row[alias] = min(vals)
                else:
                    row[alias] = max(vals)
        rows.append(row)
    first = aggs[0][2]
    rows.sort(key=lambda r: (r.get(first) is None, -(r.get(first) or 0),
                             str(r.get(group_by[0])) if group_by else ""))
    return rows[: spec["limit"]]


def _metric_from(count, vals, fn, distinct):
    if fn == "count":
        return count
    if fn == "dc":
        return len(distinct)
    if not vals:
        return None
    if fn == "avg":
        return round(sum(vals) / len(vals), 3)
    if fn == "sum":
        return round(sum(vals), 3)
    if fn == "min":
        return min(vals)
    return max(vals)


def timechart_rows(events, stage, start_ms, end_ms):
    fn = stage["fn"]
    field = stage["field"]
    split = stage["split_field"]
    iv = stage.get("interval_ms") or pick_interval(end_ms - start_ms)
    first = start_ms - (start_ms % iv)
    n = max(1, (end_ms - first + iv - 1) // iv)
    if n > MAX_BUCKETS:
        raise OriQLError("O intervalo informado gera %d buckets (maximo %d). Use um intervalo maior." % (n, MAX_BUCKETS),
                         text="", hint="Exemplo: | timechart span=1h count() by severity")
    buckets = [{"count": 0, "vals": [], "set": set(), "series": {}} for _ in range(n)]
    for e in events:
        ts = event_timestamp(e)
        if ts is None:
            continue
        idx = (ts - first) // iv
        if idx < 0:
            idx = 0
        elif idx >= n:
            idx = n - 1
        b = buckets[idx]
        b["count"] += 1
        v = e.get(field) if field else None
        if fn == "dc":
            if v is not None:
                b["set"].add(v)
        elif fn != "count" and v is not None:
            try:
                b["vals"].append(float(v))
            except (TypeError, ValueError):
                pass
        if split is not None:
            key = e.get(split)
            if key is None or key == "":
                key = "(sem valor)"
            key = str(key)
            s = b["series"].get(key)
            if s is None:
                s = {"count": 0, "vals": [], "set": set()}
                b["series"][key] = s
            s["count"] += 1
            if fn == "dc":
                if v is not None:
                    s["set"].add(v)
            elif fn != "count" and v is not None:
                try:
                    s["vals"].append(float(v))
                except (TypeError, ValueError):
                    pass
    weights = {}
    for b in buckets:
        for k, s in b["series"].items():
            weights[k] = weights.get(k, 0) + s["count"]
    ordered = [k for k, _ in sorted(weights.items(), key=lambda kv: (-kv[1], kv[0]))][: stage["limit"]]
    rows = []
    for i, b in enumerate(buckets):
        row = {"start": from_epoch_ms(first + i * iv), "start_ms": first + i * iv, "count": b["count"]}
        row["value"] = _metric_from(b["count"], b["vals"], fn, b["set"])
        for label in ordered:
            s = b["series"].get(label)
            if s is None:
                row[label] = 0 if fn == "count" else None
            else:
                row[label] = _metric_from(s["count"], s["vals"], fn, s["set"])
        rows.append(row)
    return rows, ordered


def _sort_key(row, name):
    v = row.get(name)
    if v is None or v == "":
        return (1, 0.0, "")
    if isinstance(v, bool):
        return (0, 0.0, str(v))
    if isinstance(v, (int, float)):
        return (0, float(v), "")
    return (0, 0.0, str(v).casefold())


def sort_rows(rows, stage):
    name = stage["field"]
    desc = stage.get("desc", False)
    present = [r for r in rows if _sort_key(r, name)[0] == 0]
    missing = [r for r in rows if _sort_key(r, name)[0] == 1]
    present.sort(key=lambda r: _sort_key(r, name), reverse=desc)
    return present + missing


def execute_pipeline(events, pipeline, start_ms, end_ms):
    rows = list(events)
    for stage in pipeline:
        typ = stage.get("type")
        if typ == "stats":
            rows = aggregate(rows, stage)
        elif typ == "timechart":
            rows, _ = timechart_rows(rows, stage, start_ms, end_ms)
        elif typ == "sort":
            rows = sort_rows(rows, stage)
        elif typ == "head":
            rows = rows[: stage["count"]]
    return rows


def run_query(store, tenant_id, text, start_ms, end_ms, limit=DEFAULT_LIMIT):
    if not tenant_id:
        raise ValidationError("tenant_id e obrigatorio.")
    start_ms, end_ms = checked_range(start_ms, end_ms)
    compiled = compile_query(text)
    events = scan_store(store, tenant_id, start_ms, end_ms, compiled.predicate)
    if compiled.pipeline:
        aggregated = any(st.get("type") in ("stats", "timechart") for st in compiled.pipeline)
        rows = execute_pipeline(events, compiled.pipeline, start_ms, end_ms)
        if aggregated:
            for row in rows:
                for k in list(row):
                    f = get_field(k)
                    if f is not None and f.type == DATETIME and row[k] is not None:
                        row[k] = from_epoch_ms(row[k])
            columns = list(rows[0].keys()) if rows else []
            return {"mode": "aggregation", "total": len(events), "rows": rows,
                    "columns": columns, "query": compiled.text}
        formatted = [format_event(r) for r in rows[:limit]]
        return {"mode": "events", "total": len(events), "rows": formatted,
                "truncated": len(rows) > limit, "query": compiled.text}
    rows = [format_event(e) for e in events[:limit]]
    return {"mode": "events", "total": len(events), "rows": rows,
            "truncated": len(events) > limit, "query": compiled.text}