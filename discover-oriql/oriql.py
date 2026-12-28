
"""ORI SIEM — ORIQL 1.0 (oriql.py): linguagem unica de busca e analise do ORI.

Formato: um trecho de BUSCA no estilo KQL (texto livre + filtros de campo)
seguido, opcionalmente, de estagios encadeados por pipe (estilo SPL) para
agregacao. Tudo em UTC.

Semantica de campos ausentes/nulos:
  * comparadores (=, !=, >, contains...) sao FALSOS quando o campo nao existe;
  * 'campo != x' tambem exige que o campo exista;
  * 'NOT campo = x' inclui os eventos sem o campo;
  * 'campo exists' = presente, nao nulo e nao vazio;
  * 'campo is null' (ou isnull(campo)) e o oposto de exists.

O tenant_id NUNCA vem da consulta: e injetado pelo motor (ori_discover.search).
"""
from __future__ import annotations

import difflib
import functools
import math
import re
from collections import Counter
from dataclasses import dataclass, field as dcfield
from datetime import datetime, timedelta, timezone
from typing import Any

from ori_schema import FIELD_NAMES

UTC = timezone.utc
MAX_QUERY_LENGTH = 8000
AGG_FUNCS = ("count", "dc", "sum", "avg", "min", "max", "p50", "p90", "p95", "p99", "values", "first", "last")
VALUE_FUNCS = ("lower", "upper", "len", "substr", "concat", "coalesce", "tostring", "tonumber")


class OriQLError(Exception):
    """Erro de sintaxe ou validacao da ORIQL, com posicao e dica."""

    def __init__(self, message, position=None, line=None, column=None, hint=None, code="E_QUERY"):
        super().__init__(message)
        self.message = message
        self.position = position
        self.line = line
        self.column = column
        self.hint = hint
        self.code = code

    def __str__(self):
        loc = ""
        if self.line:
            loc = " (linha %s, coluna %s)" % (self.line, self.column)
        txt = "%s%s" % (self.message, loc)
        if self.hint:
            txt += " — dica: " + self.hint
        return txt

    def to_dict(self):
        return {
            "code": self.code, "message": self.message, "line": self.line,
            "column": self.column, "position": self.position, "hint": self.hint,
        }


# ----------------------------------------------------------------- tempo ----

_DUR_RE = re.compile(r"^(\d+)(ms|s|m|h|d|w)$")
_DUR_UNIT = {"ms": 0.001, "s": 1, "m": 60, "h": 3600, "d": 86400, "w": 604800}


def parse_duration(text) -> int:
    m = _DUR_RE.match(str(text).strip().lower())
    if not m:
        raise OriQLError("duracao invalida %r" % (text,), hint="use 30s, 5m, 1h, 7d")
    return max(1, int(int(m.group(1)) * _DUR_UNIT[m.group(2)]))


def parse_timestamp(value):
    """Converte qualquer representacao para datetime UTC (ou None)."""
    if value is None:
        return None
    if isinstance(value, datetime):
        return value.replace(tzinfo=UTC) if value.tzinfo is None else value.astimezone(UTC)
    if isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        v = float(value)
        if v > 1e14:
            v /= 1e6
        elif v > 1e11:
            v /= 1e3
        try:
            return datetime.fromtimestamp(v, UTC)
        except (ValueError, OSError, OverflowError):
            return None
    if isinstance(value, str):
        s = value.strip()
        if not s:
            return None
        if s.endswith("Z") or s.endswith("z"):
            s = s[:-1] + "+00:00"
        try:
            dt = datetime.fromisoformat(s)
        except ValueError:
            try:
                return parse_timestamp(float(value))
            except (ValueError, TypeError):
                return None
        return dt.replace(tzinfo=UTC) if dt.tzinfo is None else dt.astimezone(UTC)
    return None


def parse_time(value, now=None):
    """Aceita datetime, ISO-8601, epoch e relativo ('-24h', 'now')."""
    now = now or datetime.now(UTC)
    if value is None:
        return None
    if isinstance(value, str):
        s = value.strip()
        if not s:
            return None
        if s.lower() == "now":
            return now
        if s.startswith("-"):
            return now - timedelta(seconds=parse_duration(s[1:]))
    return parse_timestamp(value)


def iso_utc(epoch) -> str:
    return datetime.fromtimestamp(float(epoch), UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


# --------------------------------------------------------------- tokens ------

_WORD_CHARS = set("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_@./:*?-")
_WORD_START = set("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ_@./*?")
_OPS2 = (">=", "<=", "!=", "<>", "==", "!~", "=~")


@dataclass
class Token:
    kind: str
    value: str
    pos: int


def _line_col(text, pos):
    line = text.count("\n", 0, pos) + 1
    last = text.rfind("\n", 0, pos)
    return line, pos - last


def tokenize(text: str):
    tokens = []
    i, n = 0, len(text)
    while i < n:
        ch = text[i]
        if ch in " \t\r\n":
            i += 1
            continue
        if ch in "\"'":
            quote, j, buf = ch, i + 1, []
            while j < n and text[j] != quote:
                if text[j] == "\\" and j + 1 < n:
                    buf.append(text[j + 1])
                    j += 2
                    continue
                buf.append(text[j])
                j += 1
            if j >= n:
                line, col = _line_col(text, i)
                raise OriQLError("string nao fechada", i, line, col, "feche as aspas", "E_SYNTAX")
            tokens.append(Token("STRING", "".join(buf), i))
            i = j + 1
            continue
        if ch == "|":
            tokens.append(Token("PIPE", "|", i)); i += 1; continue
        if ch == "(":
            tokens.append(Token("LPAREN", "(", i)); i += 1; continue
        if ch == ")":
            tokens.append(Token("RPAREN", ")", i)); i += 1; continue
        if ch == ",":
            tokens.append(Token("COMMA", ",", i)); i += 1; continue
        if text[i:i + 2] in _OPS2:
            tokens.append(Token("OP", text[i:i + 2], i)); i += 2; continue
        if ch in "=><~!":
            tokens.append(Token("OP", ch, i)); i += 1; continue
        if ch == "-" and i + 1 < n and text[i + 1].isalpha():
            tokens.append(Token("MINUS", "-", i)); i += 1; continue
        if ch == "-":
            tokens.append(Token("OP", "-", i)); i += 1; continue
        if ch.isdigit():
            m = re.match(r"\d+(?:\.\d+)?", text[i:])
            end = i + m.end()
            if end >= n or text[end] not in _WORD_CHARS:
                tokens.append(Token("NUMBER", m.group(0), i))
                i = end
                continue
            # Duracao colada (1h, 15m, 7d, 30s): vira WORD para o parser de span.
            j = end
            while j < n and text[j] in _WORD_CHARS:
                j += 1
            tokens.append(Token("WORD", text[i:j], i))
            i = j
            continue
        if ch in _WORD_START:
            j = i
            while j < n and text[j] in _WORD_CHARS:
                j += 1
            tokens.append(Token("WORD", text[i:j], i))
            i = j
            continue
        line, col = _line_col(text, i)
        raise OriQLError("caractere inesperado %r" % ch, i, line, col, None, "E_SYNTAX")
    return tokens


# ------------------------------------------------------------------ AST -----

@dataclass
class MatchAll:
    pass


@dataclass
class FreeText:
    text: str
    pos: int = 0


@dataclass
class Compare:
    field: str
    op: str
    value: Any
    pos: int = 0


@dataclass
class Predicate:
    fn: str
    field: str
    pos: int = 0


@dataclass
class And:
    left: Any
    right: Any


@dataclass
class Or:
    left: Any
    right: Any


@dataclass
class Not:
    child: Any


@dataclass
class Literal:
    value: Any


@dataclass
class FieldRef:
    name: str


@dataclass
class BinOp:
    op: str
    left: Any
    right: Any


@dataclass
class FuncCall:
    name: str
    args: list


@dataclass
class WhereStage:
    expr: Any


@dataclass
class AggSpec:
    func: str
    field: Any
    alias: Any = None
    pos: int = 0


@dataclass
class StatsStage:
    aggs: list
    by: list


@dataclass
class SortStage:
    keys: list


@dataclass
class HeadStage:
    n: int


@dataclass
class FieldsStage:
    names: list


@dataclass
class RenameStage:
    pairs: list


@dataclass
class EvalStage:
    name: str
    expr: Any


@dataclass
class TimechartStage:
    span: int
    aggs: list
    by: list


@dataclass
class TopStage:
    n: int
    field: str
    by: list


@dataclass
class DedupStage:
    field: str


@dataclass
class Query:
    search: Any
    stages: list = dcfield(default_factory=list)
    text: str = ""


_FILTER_KEYWORDS = {"contains", "startswith", "endswith", "in", "exists", "is", "isnull", "not"}
_NEG_OPS = {"in", "contains", "startswith", "endswith"}


class Parser:
    def __init__(self, tokens, text):
        self.tokens = tokens
        self.text = text
        self.i = 0

    # -- utilitarios -----------------------------------------------------
    def _peek(self, k=0):
        idx = self.i + k
        return self.tokens[idx] if idx < len(self.tokens) else None

    def _advance(self):
        tok = self.tokens[self.i]
        self.i += 1
        return tok

    def _error(self, message, tok=None, hint=None, code="E_SYNTAX"):
        if tok is None:
            pos = self.tokens[-1].pos + len(self.tokens[-1].value) if self.tokens else 0
        else:
            pos = tok.pos
        line, col = _line_col(self.text, pos)
        return OriQLError(message, pos, line, col, hint, code)

    def _peek_word(self, word):
        tok = self._peek()
        return tok is not None and tok.kind == "WORD" and tok.value.lower() == word

    def _expect(self, kind):
        tok = self._peek()
        if tok is None or tok.kind != kind:
            raise self._error("esperado %s" % kind, tok)
        return self._advance()

    # -- consulta --------------------------------------------------------
    def parse(self) -> Query:
        if not self.tokens:
            return Query(MatchAll(), [], self.text)
        if self.tokens[0].kind == "PIPE":
            expr = MatchAll()
        else:
            expr = self._parse_or()
        stages = []
        while True:
            tok = self._peek()
            if tok is None:
                break
            if tok.kind == "PIPE":
                self._advance()
                stages.append(self._parse_stage())
                continue
            raise self._error(
                "conteudo inesperado %r" % tok.value, tok,
                "combine termos com AND/OR ou use '|' para iniciar um estagio",
            )
        return Query(expr, stages, self.text)

    def _parse_or(self):
        node = self._parse_and()
        while self._peek_word("or"):
            self._advance()
            node = Or(node, self._parse_and())
        return node

    def _parse_and(self):
        node = self._parse_not()
        while True:
            tok = self._peek()
            if tok is None:
                break
            if tok.kind == "WORD" and tok.value.lower() == "and":
                self._advance()
                node = And(node, self._parse_not())
                continue
            if tok.kind in ("WORD", "STRING", "NUMBER", "LPAREN") and not (
                tok.kind == "WORD" and tok.value.lower() in ("and", "or")
            ):
                node = And(node, self._parse_not())
                continue
            break
        return node

    def _parse_not(self):
        tok = self._peek()
        if tok is not None and (
            (tok.kind == "WORD" and tok.value.lower() == "not")
            or (tok.kind == "OP" and tok.value == "!")
        ):
            self._advance()
            return Not(self._parse_not())
        return self._parse_primary()

    def _looks_like_filter(self):
        tok = self._peek(0)
        if tok is None or tok.kind != "WORD":
            return False
        nxt = self._peek(1)
        if nxt is None:
            return False
        if nxt.kind in ("OP", "LPAREN"):
            return True
        if nxt.kind == "WORD":
            w = nxt.value.lower()
            if w == "not":
                after = self._peek(2)
                return after is not None and after.kind == "WORD" and after.value.lower() in _NEG_OPS
            return w in _FILTER_KEYWORDS
        return False

    def _parse_primary(self):
        tok = self._peek()
        if tok is None:
            raise self._error("expressao incompleta")
        if tok.kind == "LPAREN":
            self._advance()
            node = self._parse_or()
            if self._peek() is None or self._peek().kind != "RPAREN":
                raise self._error("esperado ')'", self._peek())
            self._advance()
            return node
        if tok.kind == "OP" and tok.value == "!":
            self._advance()
            return Not(self._parse_not())
        if tok.kind == "WORD" and self._looks_like_filter():
            return self._parse_filter()
        if tok.kind in ("WORD", "STRING", "NUMBER"):
            self._advance()
            if tok.kind == "WORD" and tok.value == "*":
                return MatchAll()
            return FreeText(tok.value, tok.pos)
        raise self._error("termo invalido %r" % tok.value, tok)

    def _parse_filter(self):
        ftok = self._advance()
        name = ftok.value
        nxt = self._peek()

        # isnull(campo) / exists(campo)
        if nxt is not None and nxt.kind == "LPAREN":
            self._advance()
            inner = self._peek()
            if inner is None or inner.kind != "WORD":
                raise self._error("esperado nome de campo em %s()" % name, inner)
            self._advance()
            if self._peek() is None or self._peek().kind != "RPAREN":
                raise self._error("esperado ')' em %s()" % name, self._peek())
            self._advance()
            return Predicate("isnull" if name.lower() == "isnull" else "exists", inner.value, ftok.pos)

        if nxt is None:
            raise self._error("esperado operador apos %r" % name, None)

        negated = False
        if nxt.kind == "OP":
            self._advance()
            opmap = {"=": "=", "==": "==", "!=": "!=", "<>": "!=", ">": ">", ">=": ">=",
                     "<": "<", "<=": "<=", "~": "~", "=~": "~", "!~": "!~"}
            op = opmap.get(nxt.value, nxt.value)
        elif nxt.kind == "WORD":
            w = nxt.value.lower()
            if w == "not":
                self._advance()
                w2 = self._peek()
                if w2 is None or w2.kind != "WORD" or w2.value.lower() not in _NEG_OPS:
                    raise self._error("esperado 'in', 'contains', 'startswith' ou 'endswith' apos 'not'", w2)
                self._advance()
                op = "!" + w2.value.lower()
            elif w in ("contains", "startswith", "endswith", "in", "exists", "is"):
                self._advance()
                op = w
            else:
                raise self._error("operador invalido %r apos %s" % (nxt.value, name), nxt)
        else:
            raise self._error("esperado operador apos %r" % name, nxt)

        if op == "exists":
            return Compare(name, "exists", None, ftok.pos)
        if op == "is":
            neg = False
            if self._peek_word("not"):
                self._advance()
                neg = True
            w = self._peek()
            if w is None or w.kind != "WORD" or w.value.lower() != "null":
                raise self._error("esperado 'null' apos 'is'", w)
            self._advance()
            return Compare(name, "notnull" if neg else "isnull", None, ftok.pos)
        if op in ("in", "!in"):
            lp = self._peek()
            if lp is None or lp.kind != "LPAREN":
                raise self._error("esperado '(' apos '%s'" % op, lp)
            self._advance()
            values = []
            while True:
                values.append(self._parse_value())
                tok = self._peek()
                if tok is not None and tok.kind == "COMMA":
                    self._advance()
                    continue
                if tok is not None and tok.kind == "RPAREN":
                    self._advance()
                    break
                raise self._error("esperado ',' ou ')' na lista do operador in", tok)
            if not values:
                raise self._error("lista vazia no operador in", ftok)
            return Compare(name, op, values, ftok.pos)
        return Compare(name, op, self._parse_value(), ftok.pos)

    def _parse_value(self):
        tok = self._peek()
        if tok is None:
            raise self._error("esperado valor apos o operador", None)
        if tok.kind == "STRING":
            self._advance()
            return tok.value
        if tok.kind == "NUMBER":
            self._advance()
            return int(tok.value) if tok.value.isdigit() else float(tok.value)
        if tok.kind == "WORD":
            self._advance()
            return tok.value
        if tok.kind == "MINUS" or (tok.kind == "OP" and tok.value == "-"):
            self._advance()
            nt = self._peek()
            if nt is None or nt.kind != "NUMBER":
                raise self._error("esperado numero apos '-'", nt)
            self._advance()
            return -int(nt.value) if nt.value.isdigit() else -float(nt.value)
        raise self._error("valor invalido %r" % tok.value, tok)

    # -- estagios --------------------------------------------------------
    def _parse_stage(self):
        tok = self._peek()
        if tok is None or tok.kind != "WORD":
            raise self._error("esperado o nome de um estagio apos '|'", tok)
        name = tok.value.lower()
        self._advance()

        if name == "where":
            return WhereStage(self._parse_or())

        if name in ("stats", "timechart"):
            span = None
            if name == "timechart" and self._peek_word("span"):
                self._advance()
                eq = self._peek()
                if eq is None or eq.kind != "OP" or eq.value != "=":
                    raise self._error("esperado '=' apos span", eq)
                self._advance()
                dtok = self._peek()
                if dtok is None or dtok.kind not in ("WORD", "NUMBER"):
                    raise self._error("esperado duracao apos span=", dtok)
                self._advance()
                span = parse_duration(dtok.value)
            aggs, by = self._parse_agg_list()
            if name == "stats":
                return StatsStage(aggs, by)
            return TimechartStage(span or 3600, aggs, by)

        if name == "sort":
            keys = []
            while True:
                desc = False
                tok = self._peek()
                if tok is not None and (tok.kind == "MINUS" or (tok.kind == "OP" and tok.value == "-")):
                    self._advance()
                    desc = True
                ftok = self._peek()
                if ftok is None or ftok.kind != "WORD":
                    raise self._error("esperado campo no estagio sort", ftok)
                self._advance()
                if self._peek_word("desc"):
                    self._advance()
                    desc = True
                elif self._peek_word("asc"):
                    self._advance()
                keys.append((ftok.value, desc))
                tok = self._peek()
                if tok is not None and tok.kind == "COMMA":
                    self._advance()
                    continue
                break
            return SortStage(keys)

        if name in ("head", "limit"):
            tok = self._peek()
            if tok is None or tok.kind != "NUMBER":
                raise self._error("esperado numero no estagio %s" % name, tok)
            self._advance()
            n = int(float(tok.value))
            if n < 0:
                raise self._error("numero negativo no estagio %s" % name, tok)
            return HeadStage(n)

        if name in ("fields", "table"):
            return FieldsStage(self._parse_field_list(allow_star=True))

        if name == "rename":
            pairs = []
            while True:
                tok = self._peek()
                if tok is None or tok.kind != "WORD":
                    raise self._error("esperado campo antigo no estagio rename", tok)
                self._advance()
                if not self._peek_word("as"):
                    raise self._error("esperado 'as' no estagio rename", self._peek())
                self._advance()
                tok2 = self._peek()
                if tok2 is None or tok2.kind != "WORD":
                    raise self._error("esperado campo novo no estagio rename", tok2)
                self._advance()
                pairs.append((tok.value, tok2.value))
                t = self._peek()
                if t is not None and t.kind == "COMMA":
                    self._advance()
                    continue
                break
            return RenameStage(pairs)

        if name == "eval":
            tok = self._peek()
            if tok is None or tok.kind != "WORD":
                raise self._error("esperado nome de campo no estagio eval", tok)
            self._advance()
            eq = self._peek()
            if eq is None or eq.kind != "OP" or eq.value != "=":
                raise self._error("esperado '=' no estagio eval", eq)
            self._advance()
            return EvalStage(tok.value, self._parse_vadd())

        if name == "top":
            n = 10
            tok = self._peek()
            if tok is not None and tok.kind == "NUMBER":
                self._advance()
                n = int(float(tok.value))
                tok = self._peek()
            if tok is None or tok.kind != "WORD":
                raise self._error("esperado campo no estagio top", tok)
            self._advance()
            by = []
            if self._peek_word("by"):
                self._advance()
                by = self._parse_field_list()
            return TopStage(n, tok.value, by)

        if name == "dedup":
            tok = self._peek()
            if tok is None or tok.kind != "WORD":
                raise self._error("esperado campo no estagio dedup", tok)
            self._advance()
            return DedupStage(tok.value)

        raise self._error("estagio desconhecido %r" % name, tok,
                          "estagios validos: where, stats, timechart, top, sort, head, fields, rename, eval, dedup")

    def _parse_agg_list(self):
        aggs, by = [], []
        while True:
            if self._peek_word("by"):
                self._advance()
                by = self._parse_field_list()
                break
            aggs.append(self._parse_agg())
            tok = self._peek()
            if tok is not None and tok.kind == "COMMA":
                self._advance()
                continue
            if self._peek_word("by"):
                self._advance()
                by = self._parse_field_list()
            break
        if not aggs:
            raise self._error("informe ao menos uma funcao de agregacao (ex.: count())")
        return aggs, by

    def _parse_agg(self):
        tok = self._peek()
        if tok is None or tok.kind != "WORD":
            raise self._error("esperado funcao de agregacao", tok)
        func = tok.value.lower()
        if func not in AGG_FUNCS:
            raise self._error("funcao de agregacao desconhecida %r" % tok.value, tok,
                              "funcoes validas: " + ", ".join(AGG_FUNCS))
        self._advance()
        lp = self._peek()
        if lp is None or lp.kind != "LPAREN":
            if func == "count":
                # "count" puro (sem parenteses) e aceito como count().
                alias = None
                if self._peek_word("as"):
                    self._advance()
                    a = self._peek()
                    if a is None or a.kind != "WORD":
                        raise self._error("esperado apelido apos 'as'", a)
                    alias = a.value
                    self._advance()
                return AggSpec(func, None, alias, tok.pos)
            raise self._error("esperado '(' apos %s" % func, lp)
        self._advance()
        arg = None
        inner = self._peek()
        if inner is None:
            raise self._error("esperado campo ou ')' em %s()" % func)
        if inner.kind == "RPAREN":
            self._advance()
        else:
            if inner.kind != "WORD":
                raise self._error("esperado nome de campo em %s()" % func, inner)
            arg = inner.value
            self._advance()
            close = self._peek()
            if close is None or close.kind != "RPAREN":
                raise self._error("esperado ')' em %s()" % func, close)
            self._advance()
        alias = None
        if self._peek_word("as"):
            self._advance()
            a = self._peek()
            if a is None or a.kind != "WORD":
                raise self._error("esperado apelido apos 'as'", a)
            alias = a.value
            self._advance()
        return AggSpec(func, arg, alias, tok.pos)

    def _parse_field_list(self, allow_star=False):
        names = []
        while True:
            tok = self._peek()
            if tok is None or tok.kind != "WORD":
                if not names:
                    raise self._error("esperado nome de campo", tok)
                break
            if tok.value == "*" and not allow_star:
                break
            self._advance()
            names.append(tok.value)
            t = self._peek()
            if t is not None and t.kind == "COMMA":
                self._advance()
                continue
            break
        return names

    # -- expressoes de valor (eval) --------------------------------------
    def _parse_vadd(self):
        node = self._parse_vatom()
        while True:
            tok = self._peek()
            if tok is not None and tok.kind == "OP" and tok.value in ("+", "-"):
                self._advance()
                node = BinOp(tok.value, node, self._parse_vatom())
                continue
            break
        return node

    def _parse_vatom(self):
        tok = self._peek()
        if tok is None:
            raise self._error("esperado valor na expressao")
        if tok.kind == "LPAREN":
            self._advance()
            node = self._parse_vadd()
            if self._peek() is None or self._peek().kind != "RPAREN":
                raise self._error("esperado ')' na expressao", self._peek())
            self._advance()
            return node
        if tok.kind == "STRING":
            self._advance()
            return Literal(tok.value)
        if tok.kind == "NUMBER":
            self._advance()
            return Literal(int(tok.value) if tok.value.isdigit() else float(tok.value))
        if tok.kind == "MINUS" or (tok.kind == "OP" and tok.value == "-"):
            self._advance()
            return BinOp("-", Literal(0), self._parse_vatom())
        if tok.kind == "WORD":
            self._advance()
            nxt = self._peek()
            if nxt is not None and nxt.kind == "LPAREN":
                fname = tok.value.lower()
                if fname not in VALUE_FUNCS:
                    raise self._error("funcao desconhecida %r" % tok.value, tok,
                                      "funcoes validas: " + ", ".join(VALUE_FUNCS))
                self._advance()
                args = []
                p = self._peek()
                if p is not None and p.kind != "RPAREN":
                    while True:
                        args.append(self._parse_vadd())
                        t = self._peek()
                        if t is not None and t.kind == "COMMA":
                            self._advance()
                            continue
                        break
                if self._peek() is None or self._peek().kind != "RPAREN":
                    raise self._error("esperado ')' em %s()" % fname, self._peek())
                self._advance()
                return FuncCall(fname, args)
            if tok.value == "*":
                return Literal("*")
            return FieldRef(tok.value)
        raise self._error("valor invalido %r" % tok.value, tok)


def parse_query(text, strict=True, known_fields=None) -> Query:
    text = "" if text is None else str(text)
    if len(text) > MAX_QUERY_LENGTH:
        raise OriQLError("consulta longa demais (%d caracteres)" % len(text), hint="limite de %d" % MAX_QUERY_LENGTH)
    q = Parser(tokenize(text), text).parse()
    q.text = text
    if strict:
        validate_query(q, strict=True, known_fields=known_fields)
    return q


def walk_expr(node):
    yield node
    for attr in ("left", "right", "child", "expr"):
        sub = getattr(node, attr, None)
        if sub is not None and hasattr(sub, "__dataclass_fields__"):
            for item in walk_expr(sub):
                yield item
    if isinstance(node, (FuncCall,)):
        for a in node.args:
            if hasattr(a, "__dataclass_fields__"):
                for item in walk_expr(a):
                    yield item


def _unknown_field(name, known, text, pos):
    matches = difflib.get_close_matches(name, sorted(known), n=1, cutoff=0.6)
    hint = "voce quis dizer '%s'?" % matches[0] if matches else "veja o modelo canonico em ori_schema.CANONICAL_FIELDS"
    line, col = _line_col(text, pos) if text else (None, None)
    return OriQLError("campo desconhecido '%s'" % name, pos, line, col, hint, "E_FIELD")


def validate_query(q, strict=True, known_fields=None):
    """Valida campos (com sugestao) e nomes de agregacao. Retorna avisos."""
    known = set(known_fields) if known_fields else set(FIELD_NAMES)
    text = q.text or ""
    warnings = []

    def check(name, pos):
        if strict and name not in known:
            raise _unknown_field(name, known, text, pos)

    for node in walk_expr(q.search):
        if isinstance(node, Compare):
            check(node.field, node.pos)
        elif isinstance(node, Predicate):
            check(node.field, node.pos)

    local = set(known)
    for st in q.stages:
        if isinstance(st, WhereStage):
            for node in walk_expr(st.expr):
                if isinstance(node, Compare):
                    check(node.field, node.pos)
                elif isinstance(node, Predicate):
                    check(node.field, node.pos)
        elif isinstance(st, (StatsStage, TimechartStage)):
            for a in st.aggs:
                if a.field and a.field != "*":
                    check(a.field, a.pos)
            for b in st.by:
                check(b, 0)
            for a in st.aggs:
                # A coluna de saida e o alias explicito, quando houver
                # (o executor usa agg.alias or _default_alias(agg)).
                local.add(a.alias or _default_alias(a))
            for b in st.by:
                local.add(b)
            if isinstance(st, TimechartStage):
                local.add("_time")
        elif isinstance(st, SortStage):
            for f, _d in st.keys:
                if strict and f not in local and f not in known:
                    raise _unknown_field(f, local, text, 0)
        elif isinstance(st, TopStage):
            check(st.field, 0)
            for b in st.by:
                check(b, 0)
            local.add("count")
            local.add(st.field)
        elif isinstance(st, FieldsStage):
            for n in st.names:
                if strict and n not in local and n not in known:
                    raise _unknown_field(n, local, text, 0)
            local = set(st.names)
        elif isinstance(st, RenameStage):
            for old, new in st.pairs:
                if strict and old not in local and old not in known:
                    raise _unknown_field(old, local, text, 0)
                local.add(new)
        elif isinstance(st, EvalStage):
            local.add(st.name)
        elif isinstance(st, DedupStage):
            check(st.field, 0)
    return warnings


# ------------------------------------------------------------ avaliação -----

def _get(event, path):
    if not isinstance(event, dict):
        return None
    if path in event:
        return event[path]
    cur = event
    for part in path.split("."):
        if isinstance(cur, dict) and part in cur:
            cur = cur[part]
        else:
            return None
    return cur


def _exists(value):
    return value is not None and value != ""


@functools.lru_cache(maxsize=512)
def _glob_re(pattern):
    out = ["^"]
    for ch in pattern:
        if ch == "*":
            out.append(".*")
        elif ch == "?":
            out.append(".")
        else:
            out.append(re.escape(ch))
    out.append("$")
    return re.compile("".join(out), re.IGNORECASE | re.DOTALL)


def _to_number(value):
    if isinstance(value, bool) or value is None:
        return None
    if isinstance(value, (int, float)):
        return float(value)
    if isinstance(value, str):
        try:
            return float(value.strip())
        except ValueError:
            return None
    return None


def _eq(value, target, case_sensitive=False):
    if value is None:
        return False
    if isinstance(target, str):
        if "*" in target or "?" in target:
            return bool(_glob_re(target).match(str(value)))
        if case_sensitive:
            return str(value) == target
        return str(value).lower() == target.lower()
    if isinstance(target, bool):
        return bool(value) == target
    if isinstance(target, (int, float)):
        n = _to_number(value)
        return n is not None and n == float(target)
    return str(value) == str(target)


def _compare_order(value, target, op):
    if value is None:
        return False
    nv, nt = _to_number(value), _to_number(target)
    if nv is not None and nt is not None:
        a, b = nv, nt
    else:
        dv = parse_timestamp(value)
        dt = parse_timestamp(target) if isinstance(target, str) else None
        if dv is not None and dt is not None:
            a, b = dv.timestamp(), dt.timestamp()
        else:
            a, b = str(value).lower(), str(target).lower()
    if op == ">":
        return a > b
    if op == ">=":
        return a >= b
    if op == "<":
        return a < b
    return a <= b


def _iter_strings(value):
    if isinstance(value, dict):
        for v in value.values():
            for s in _iter_strings(v):
                yield s
    elif isinstance(value, (list, tuple)):
        for v in value:
            for s in _iter_strings(v):
                yield s
    elif value is not None:
        yield str(value)


def _free_text(event, text):
    if text == "*":
        return True
    needle = str(text).lower()
    has_wild = "*" in needle or "?" in needle
    for s in _iter_strings(event):
        if has_wild:
            if _glob_re(needle).match(s):
                return True
        elif needle in s.lower():
            return True
    return False


def eval_node(node, event):
    if isinstance(node, MatchAll):
        return True
    if isinstance(node, FreeText):
        return _free_text(event, node.text)
    if isinstance(node, Predicate):
        v = _get(event, node.field)
        return _exists(v) if node.fn == "exists" else not _exists(v)
    if isinstance(node, Compare):
        return _eval_compare(node, event)
    if isinstance(node, And):
        return eval_node(node.left, event) and eval_node(node.right, event)
    if isinstance(node, Or):
        return eval_node(node.left, event) or eval_node(node.right, event)
    if isinstance(node, Not):
        return not eval_node(node.child, event)
    raise OriQLError("expressao nao suportada: %s" % type(node).__name__)


def _eval_compare(node, event):
    v = _get(event, node.field)
    op = node.op
    if op == "exists" or op == "notnull":
        return _exists(v)
    if op == "isnull":
        return not _exists(v)
    if op == "=":
        return _eq(v, node.value)
    if op == "==":
        return _eq(v, node.value, case_sensitive=True)
    if op == "!=":
        return _exists(v) and not _eq(v, node.value)
    if op in (">", ">=", "<", "<="):
        return _compare_order(v, node.value, op)
    if op == "contains":
        return _exists(v) and str(node.value).lower() in str(v).lower()
    if op == "!contains":
        return _exists(v) and str(node.value).lower() not in str(v).lower()
    if op == "startswith":
        return _exists(v) and str(v).lower().startswith(str(node.value).lower())
    if op == "!startswith":
        return _exists(v) and not str(v).lower().startswith(str(node.value).lower())
    if op == "endswith":
        return _exists(v) and str(v).lower().endswith(str(node.value).lower())
    if op == "!endswith":
        return _exists(v) and not str(v).lower().endswith(str(node.value).lower())
    if op == "in":
        return _exists(v) and any(_eq(v, item) for item in node.value)
    if op == "!in":
        return _exists(v) and not any(_eq(v, item) for item in node.value)
    if op == "~":
        return _exists(v) and re.search(str(node.value), str(v), re.IGNORECASE) is not None
    if op == "!~":
        return _exists(v) and re.search(str(node.value), str(v), re.IGNORECASE) is None
    raise OriQLError("operador nao suportado: %s" % op)


def eval_value(node, row):
    if isinstance(node, Literal):
        return node.value
    if isinstance(node, FieldRef):
        return _get(row, node.name)
    if isinstance(node, BinOp):
        a = eval_value(node.left, row)
        b = eval_value(node.right, row)
        na, nb = _to_number(a), _to_number(b)
        if node.op == "+":
            if na is not None and nb is not None:
                return na + nb
            return ("" if a is None else str(a)) + ("" if b is None else str(b))
        if na is None or nb is None:
            return None
        if node.op == "-":
            return na - nb
        if node.op == "*":
            return na * nb
        return (na / nb) if nb else None
    if isinstance(node, FuncCall):
        args = [eval_value(a, row) for a in node.args]
        return _call_value_func(node.name, args)
    return None


def _call_value_func(name, args):
    a0 = args[0] if args else None
    if name == "lower":
        return None if a0 is None else str(a0).lower()
    if name == "upper":
        return None if a0 is None else str(a0).upper()
    if name == "len":
        return 0 if a0 is None else len(str(a0))
    if name == "tostring":
        return None if a0 is None else str(a0)
    if name == "tonumber":
        return _to_number(a0)
    if name == "coalesce":
        for a in args:
            if _exists(a):
                return a
        return None
    if name == "concat":
        return "".join("" if a is None else str(a) for a in args)
    if name == "substr":
        s = "" if a0 is None else str(a0)
        start = int(_to_number(args[1]) or 0) if len(args) > 1 else 0
        length = int(_to_number(args[2])) if len(args) > 2 and _to_number(args[2]) is not None else None
        return s[start:start + length] if length is not None else s[start:]
    return None


# ------------------------------------------------------------- agregacoes ---

def _norm(value):
    if isinstance(value, (list, dict, set)):
        return str(value)
    return value


def _default_alias(agg):
    if not agg.field or agg.field == "*":
        return agg.func
    return "%s_%s" % (agg.func, agg.field.replace(".", "_"))


def _percentile(nums, p):
    if not nums:
        return None
    s = sorted(nums)
    if len(s) == 1:
        return s[0]
    k = (p / 100.0) * (len(s) - 1)
    lo = int(math.floor(k))
    hi = int(math.ceil(k))
    if lo == hi:
        return s[lo]
    return s[lo] + (s[hi] - s[lo]) * (k - lo)


def _agg_value(agg, rows):
    f = agg.func
    if f == "count":
        if not agg.field or agg.field == "*":
            return len(rows)
        return sum(1 for r in rows if _exists(_get(r, agg.field)))
    vals = [_get(r, agg.field) for r in rows]
    non_null = [v for v in vals if _exists(v)]
    if f == "dc":
        return len({str(v) for v in non_null})
    nums = [n for n in (_to_number(v) for v in non_null) if n is not None]
    if f == "sum":
        return sum(nums) if nums else 0
    if f == "avg":
        return (sum(nums) / len(nums)) if nums else None
    if f == "min":
        return min(nums) if nums else None
    if f == "max":
        return max(nums) if nums else None
    if f in ("p50", "p90", "p95", "p99"):
        return _percentile(nums, int(f[1:]))
    if f == "values":
        counter = Counter(str(v) for v in non_null)
        return [k for k, _ in counter.most_common(10)]
    if f in ("first", "last"):
        ordered = sorted(
            [r for r in rows if _exists(_get(r, agg.field))],
            key=lambda r: parse_timestamp(_get(r, "@timestamp")) or datetime.min.replace(tzinfo=UTC),
        )
        if not ordered:
            return None
        return _get(ordered[0] if f == "first" else ordered[-1], agg.field)
    raise OriQLError("agregacao nao suportada: %s" % f)


def _zero_for(agg):
    if agg.func in ("count", "dc", "sum"):
        return 0
    if agg.func == "values":
        return []
    return None


def _apply_stats(stage, rows):
    if not stage.by:
        row = {}
        for agg in stage.aggs:
            row[agg.alias or _default_alias(agg)] = _agg_value(agg, rows)
        return [row]
    groups, order = {}, []
    for r in rows:
        key = tuple(_norm(_get(r, f)) for f in stage.by)
        if key not in groups:
            groups[key] = []
            order.append(key)
        groups[key].append(r)
    out = []
    for key in order:
        grp = groups[key]
        row = {f: kv for f, kv in zip(stage.by, key)}
        for agg in stage.aggs:
            row[agg.alias or _default_alias(agg)] = _agg_value(agg, grp)
        out.append(row)
    return out


def _apply_timechart(stage, rows, ctx):
    span = max(1, int(stage.span or 3600))
    stamps = []
    for r in rows:
        ts = parse_timestamp(_get(r, "@timestamp"))
        if ts is not None:
            stamps.append(ts)
    start = ctx.get("time_from") or (min(stamps) if stamps else None)
    end = ctx.get("time_to") or ((max(stamps) + timedelta(seconds=1)) if stamps else None)
    if start is None or end is None:
        return []
    first = int(start.timestamp()) // span * span
    last = int(end.timestamp())
    buckets = list(range(first, max(first + span, last + 1), span))

    groups, by_values = {}, set()
    for r in rows:
        ts = parse_timestamp(_get(r, "@timestamp"))
        if ts is None:
            continue
        b = int(ts.timestamp()) // span * span
        tail = tuple(_norm(_get(r, f)) for f in stage.by)
        groups.setdefault((b,) + tail, []).append(r)
        if stage.by:
            by_values.add(tail)

    out = []
    tail_list = [()] if not stage.by else sorted(by_values, key=lambda t: str(t))
    for b in buckets:
        for tail in tail_list:
            grp = groups.get((b,) + tail, [])
            row = {"_time": iso_utc(b), "_bucket": b}
            for f, v in zip(stage.by, tail):
                row[f] = v
            for agg in stage.aggs:
                row[agg.alias or _default_alias(agg)] = _agg_value(agg, grp) if grp else _zero_for(agg)
            out.append(row)
    return out


def sort_rows(rows, keys):
    out = list(rows)
    for field, desc in reversed(keys):
        non_null = [r for r in out if _get(r, field) is not None]
        nulls = [r for r in out if _get(r, field) is None]
        non_null.sort(key=_sort_key(field), reverse=desc)
        out = non_null + nulls
    return out


def _sort_key(field):
    def key(row):
        v = _get(row, field)
        n = _to_number(v)
        if n is not None:
            return (0, n)
        ts = parse_timestamp(v) if isinstance(v, str) else None
        if ts is not None:
            return (1, ts.timestamp())
        return (2, str(v).lower())
    return key


def apply_stage(stage, rows, ctx=None):
    ctx = ctx or {}
    if isinstance(stage, WhereStage):
        return [r for r in rows if eval_node(stage.expr, r)]
    if isinstance(stage, StatsStage):
        return _apply_stats(stage, rows)
    if isinstance(stage, TimechartStage):
        return _apply_timechart(stage, rows, ctx)
    if isinstance(stage, TopStage):
        by = [stage.field] + list(stage.by)
        agg = [AggSpec("count", None, "count", 0)]
        out = _apply_stats(StatsStage(agg, by), rows)
        out = sort_rows(out, [("count", True)])
        return out[: stage.n]
    if isinstance(stage, SortStage):
        return sort_rows(rows, stage.keys)
    if isinstance(stage, HeadStage):
        return rows[: stage.n]
    if isinstance(stage, FieldsStage):
        return [{n: _get(r, n) for n in stage.names} for r in rows]
    if isinstance(stage, RenameStage):
        out = []
        for r in rows:
            nr = dict(r)
            for old, new in stage.pairs:
                nr[new] = nr.pop(old) if old in nr else None
            out.append(nr)
        return out
    if isinstance(stage, EvalStage):
        out = []
        for r in rows:
            nr = dict(r)
            nr[stage.name] = eval_value(stage.expr, r)
            out.append(nr)
        return out
    if isinstance(stage, DedupStage):
        seen, out = set(), []
        for r in rows:
            key = str(_norm(_get(r, stage.field)))
            if key in seen:
                continue
            seen.add(key)
            out.append(r)
        return out
    raise OriQLError("estagio nao suportado: %s" % type(stage).__name__)


@dataclass
class QueryResult:
    rows: list
    matched_events: int
    warnings: list
    query: Query


def run_query(query, events, *, tenant_id=None, time_from=None, time_to=None,
              strict_fields=True, known_fields=None) -> QueryResult:
    """Executa a consulta. O tenant e a janela de tempo sao aplicados ANTES
    de qualquer estagio, com intervalo semiaberto [time_from, time_to) em UTC."""
    if isinstance(query, str):
        q = parse_query(query, strict=strict_fields, known_fields=known_fields)
    else:
        q = query
    warnings = validate_query(q, strict=False) if isinstance(query, str) else []

    tf = parse_time(time_from) if time_from is not None else None
    tt = parse_time(time_to) if time_to is not None else None
    ctx = {"time_from": tf, "time_to": tt}
    tenant = None if tenant_id is None else str(tenant_id)

    matched = []
    for ev in events:
        if tenant is not None and str(ev.get("tenant_id")) != tenant:
            continue
        if tf is not None or tt is not None:
            ts = parse_timestamp(_get(ev, "@timestamp"))
            if ts is None:
                continue
            if tf is not None and ts < tf:
                continue
            if tt is not None and ts >= tt:
                continue
        if not eval_node(q.search, ev):
            continue
        matched.append(ev)

    rows = matched
    for st in q.stages:
        rows = apply_stage(st, rows, ctx)
    return QueryResult(rows=rows, matched_events=len(matched), warnings=warnings, query=q)
