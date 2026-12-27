"""Correlação temporal sobre acertos de regras de detecção.

Tipos suportados (campo ``correlation.type`` da regra YAML):
- ``event_count``: N acertos das regras listadas na janela.
- ``value_count``: N valores distintos de ``correlation.field``.
- ``temporal_ordered``: acertos na ordem de ``correlation.rules``.

Exemplo:
    id: corr-bruteforce
    title: Força bruta de autenticação
    level: high
    correlation:
      type: event_count
      rules: [auth-falha-001]
      group_by: [user.name, source.ip]
      timespan: 5m
      threshold: {gte: 5}

Performance: regras são compiladas uma vez e indexadas por ``rule_id``
(feed só toca as correlações que usam aquela regra). Por grupo, os hits
ficam ordenados por timestamp e o limiar da janela ativa (ancorada no
hit mais recente) é mantido incrementalmente — contagem O(1), distintos
via contador O(1) amortizado e ordem temporal via bisect nas filas por
regra O(k·log n) — sem re-varrer/re-ordenar o buffer a cada feed (o
caminho antigo era O(n·log n) por feed, quadrático no fluxo). Evento
atrasado avalia também a janela ancorada nele por varredura do trecho
(caminho raro). Estado de grupos/cooldowns expirados é evictado por
watermark (maior timestamp visto): grupo sem hit há >2 janelas e
cooldown vencido saem da memória, com varredura amortizada O(1)/feed.
"""
from __future__ import annotations

import bisect
import json
import math
import re
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any

from .models import Alert, Event
from .rules import Rule, RuleError

_SPAN = re.compile(r"^(\d+)\s*([smhd])$")


def parse_timespan(value: Any) -> timedelta:
    """Converte duração (número = segundos, ou 30s/5m/1h/1d) em timedelta; inválida levanta RuleError."""
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        seconds = float(value)
    else:
        m = _SPAN.match(str(value).strip().lower())
        if not m:
            raise RuleError(f"timespan inválido: {value!r} (use 30s, 5m, 1h, 1d)")
        try:
            amount, unit = int(m.group(1)), m.group(2)
        except ValueError:  # dígitos demais p/ int() do Python
            raise RuleError(f"timespan inválido: {value!r}") from None
        seconds = amount * {"s": 1, "m": 60, "h": 3600, "d": 86400}[m.group(2)]
    # janela zero/negativa/NaN/inf quebraria a correlação em silêncio;
    # teto de ~10 anos evita OverflowError de timedelta/datetime
    if not math.isfinite(seconds) or seconds <= 0 or seconds > 3660 * 86400:
        raise RuleError(f"timespan fora da faixa (0, 3660d]: {value!r}")
    return timedelta(seconds=seconds)


MAX_HITS_PER_GROUP = 2_000  # teto de memória por (regra, grupo)


def _canon(value: Any) -> Any:
    """Chave hashável p/ valor de grupo/distinto (lista/dict/set viram JSON)."""
    try:
        hash(value)
        return value
    except TypeError:
        return json.dumps(value, sort_keys=True, default=str)


def _ts(event: Event):
    """Timestamp do evento com fuso (naive = UTC), sem mutar o evento."""
    ts = event.timestamp
    return ts if ts.tzinfo else ts.replace(tzinfo=timezone.utc)


@dataclass
class _Hit:
    """Acerto de regra de detecção guardado na janela de correlação."""
    rule_id: str
    event: Event
    ts: datetime
    seq: int
    value: Any = None  # _canon(event.get(field)) p/ value_count; None=ausente


@dataclass(frozen=True)
class _Compiled:
    """Regra de correlação pré-compilada (sem re-parse a cada feed)."""
    rule: Rule
    kind: str
    rules: tuple[str, ...]
    group_by: tuple[str, ...]
    window: timedelta
    limit: int
    field: str | None


@dataclass
class _Buffer:
    """Hits de um (regra, grupo) ordenados por (ts, seq).

    ``hits[head:active_start]`` = retidos p/ evento atrasado (até 2
    janelas atrás do mais recente); ``hits[active_start:]`` = janela
    ativa ancorada no hit mais recente, refletida em ``counter``
    (value_count) e ``queues`` (temporal_ordered: por rule_id, lista
    ordenada de (ts, seq) com offset de cabeça p/ expiração O(1)).
    """
    compiled: _Compiled
    hits: list[_Hit] = field(default_factory=list)
    head: int = 0
    active_start: int = 0
    counter: dict[Any, int] = field(default_factory=dict)
    queues: dict[str, list] = field(default_factory=dict)  # rid -> [lista, head]
    seen: set[tuple[str, str]] = field(default_factory=set)

    def __len__(self) -> int:
        return len(self.hits) - self.head

    def __iter__(self):
        return iter(self.hits[self.head:])

    @property
    def newest_ts(self) -> datetime | None:
        return self.hits[-1].ts if len(self) else None


class Correlator:
    """Janela deslizante por (regra de correlação, chave de grupo).

    Após disparar, entra em cooldown de 1 janela para o mesmo grupo,
    evitando tempestade de alertas duplicados.
    """

    def __init__(self, rules: list[Rule]):
        """Separa as regras de correlação, valida cada uma e prepara buffers e cooldowns por grupo."""
        self.rules = [r for r in rules if r.is_correlation]
        self._buffers: dict[tuple[str, tuple], _Buffer] = {}
        self._cooldown_until: dict[tuple[str, tuple], Any] = {}
        self._seen: dict[tuple[str, tuple], set[tuple[str, str]]] = {}
        self._by_rule_id: dict[str, list[_Compiled]] = defaultdict(list)
        self._seq = 0
        self._watermark: datetime | None = None
        self._feeds_since_sweep = 0
        self._last_sweep_watermark: datetime | None = None
        self._max_window = timedelta(0)
        for rule in self.rules:
            self._validate(rule)
            compiled = self._compile(rule)
            self._max_window = max(self._max_window, compiled.window)
            for rule_id in dict.fromkeys(compiled.rules):
                self._by_rule_id[rule_id].append(compiled)

    @staticmethod
    def _compile(rule: Rule) -> _Compiled:
        corr = rule.correlation or {}
        threshold = corr.get("threshold") or {}
        limit = int(threshold.get("gte", threshold.get("gt", 0)) or 0)
        if "gt" in threshold:
            limit = int(threshold["gt"]) + 1
        return _Compiled(
            rule=rule, kind=corr["type"], rules=tuple(corr["rules"]),
            group_by=tuple(corr.get("group_by") or []),
            window=parse_timespan(corr.get("timespan", "5m")),
            limit=max(limit, 1), field=corr.get("field"))

    @staticmethod
    def _validate(rule: Rule) -> None:
        """Valida tipo, regras, timespan e field (value_count) da correlação; erro levanta RuleError."""
        corr = rule.correlation or {}
        if corr.get("type") not in ("event_count", "value_count", "temporal_ordered"):
            raise RuleError(f"{rule.id}: correlation.type inválido: {corr.get('type')!r}")
        rules = corr.get("rules")
        if not isinstance(rules, (list, tuple)) or not rules \
                or not all(isinstance(r, str) and r for r in rules):
            raise RuleError(f"{rule.id}: correlation.rules deve ser lista de ids")
        group_by = corr.get("group_by") or []
        if not isinstance(group_by, (list, tuple)) \
                or not all(isinstance(g, str) and g for g in group_by):
            raise RuleError(f"{rule.id}: correlation.group_by deve ser lista de campos")
        threshold = corr.get("threshold") or {}
        if not isinstance(threshold, dict):
            raise RuleError(f"{rule.id}: correlation.threshold deve ser mapa")
        if set(threshold) - {"gte", "gt"}:
            raise RuleError(
                f"{rule.id}: correlation.threshold chaves inválidas: "
                f"{sorted(set(threshold) - {'gte', 'gt'})}")
        if "gte" in threshold and "gt" in threshold:
            raise RuleError(
                f"{rule.id}: correlation.threshold aceita gte OU gt, não ambos")
        for key in ("gte", "gt"):
            if key in threshold and (isinstance(threshold[key], bool)
                                     or not isinstance(threshold[key], int)
                                     or threshold[key] < (1 if key == "gte" else 0)):
                raise RuleError(
                    f"{rule.id}: correlation.threshold.{key} inválido: "
                    f"{threshold[key]!r}")
        parse_timespan(corr.get("timespan", "5m"))
        field = corr.get("field")
        if field is not None and not (isinstance(field, str) and field):
            raise RuleError(f"{rule.id}: correlation.field deve ser texto")
        if corr["type"] == "value_count" and not field:
            raise RuleError(f"{rule.id}: value_count exige correlation.field")

    # ------------------------------------------------- estado incremental
    @staticmethod
    def _struct_add(buf: _Buffer, hit: _Hit, *, insort: bool = False) -> None:
        kind = buf.compiled.kind
        if kind == "value_count":
            if hit.value is not None:
                buf.counter[hit.value] = buf.counter.get(hit.value, 0) + 1
        elif kind == "temporal_ordered":
            queue = buf.queues.get(hit.rule_id)
            if queue is None:
                queue = buf.queues[hit.rule_id] = [[], 0]
            if insort:
                bisect.insort(queue[0], (hit.ts, hit.seq), lo=queue[1])
            else:
                queue[0].append((hit.ts, hit.seq))

    @staticmethod
    def _struct_remove(buf: _Buffer, hit: _Hit) -> None:
        kind = buf.compiled.kind
        if kind == "value_count":
            if hit.value is not None:
                left = buf.counter.get(hit.value, 0) - 1
                if left > 0:
                    buf.counter[hit.value] = left
                else:
                    buf.counter.pop(hit.value, None)
        elif kind == "temporal_ordered":
            queue = buf.queues.get(hit.rule_id)
            if not queue:
                return
            items, qhead = queue
            if qhead < len(items) and items[qhead] == (hit.ts, hit.seq):
                qhead += 1
                if qhead > 1024 and qhead * 2 >= len(items):
                    del items[:qhead]
                    qhead = 0
                queue[1] = qhead
            else:  # remoção fora da cabeça (raro): bisect + del
                pos = bisect.bisect_left(items, (hit.ts, hit.seq), lo=qhead)
                if pos < len(items) and items[pos] == (hit.ts, hit.seq):
                    del items[pos]

    @classmethod
    def _rebuild(cls, buf: _Buffer) -> None:
        """Reconstrói janela ativa/contador/filas (após consumo atrasado)."""
        buf.counter.clear()
        buf.queues.clear()
        if not len(buf):
            buf.active_start = len(buf.hits)
            return
        cutoff = buf.hits[-1].ts - buf.compiled.window
        buf.active_start = bisect.bisect_left(
            buf.hits, cutoff, lo=buf.head, key=lambda h: h.ts)
        for hit in buf.hits[buf.active_start:]:
            cls._struct_add(buf, hit)

    @staticmethod
    def _drop_oldest(buf: _Buffer) -> None:
        """Descarta o hit mais antigo (teto/poda), mantendo estruturas."""
        hit = buf.hits[buf.head]
        if buf.head >= buf.active_start:
            Correlator._struct_remove(buf, hit)
        buf.seen.discard((hit.rule_id, hit.event.id))
        buf.head += 1
        if buf.active_start < buf.head:
            buf.active_start = buf.head
        if buf.head > 1024 and buf.head * 2 >= len(buf.hits):
            del buf.hits[:buf.head]
            buf.active_start -= buf.head
            buf.head = 0

    @classmethod
    def _cap_and_prune(cls, buf: _Buffer, newest_ts: datetime) -> None:
        while len(buf) > MAX_HITS_PER_GROUP:  # teto: descarta os mais antigos
            cls._drop_oldest(buf)
        # poda limitada: descarta só o que está >2 janelas atrás do hit
        # mais recente (memória limitada sem perder evento atrasado até
        # 1 janela além da atual)
        prune_before = newest_ts - 2 * buf.compiled.window
        while len(buf) and buf.hits[buf.head].ts < prune_before:
            cls._drop_oldest(buf)

    def _threshold_active(self, buf: _Buffer) -> bool:
        """Limiar da janela ativa via estado incremental (sem varredura)."""
        compiled = buf.compiled
        if compiled.kind == "event_count":
            return len(buf.hits) - buf.active_start >= compiled.limit
        if compiled.kind == "value_count":
            return len(buf.counter) >= compiled.limit
        # temporal_ordered: cadeia de bisect nas filas por regra
        prev: tuple[datetime, int] | None = None
        for rule_id in compiled.rules:
            queue = buf.queues.get(rule_id)
            if not queue:
                return False
            items, qhead = queue
            pos = qhead if prev is None else bisect.bisect_right(
                items, prev, lo=qhead)
            if pos >= len(items):
                return False
            prev = items[pos]
        return True

    @staticmethod
    def _threshold_hits(compiled: _Compiled, hits: list[_Hit]) -> bool:
        """Limiar sobre uma lista de hits (janela de evento atrasado)."""
        if compiled.kind == "event_count":
            return len(hits) >= compiled.limit
        if compiled.kind == "value_count":
            return len({h.value for h in hits if h.value is not None}) \
                >= compiled.limit
        wanted, idx = compiled.rules, 0
        for hit in hits:
            if idx < len(wanted) and hit.rule_id == wanted[idx]:
                idx += 1
        return idx == len(wanted)

    def _consume_active(self, buf_key: tuple, buf: _Buffer) -> list[_Hit]:
        hits = buf.hits[buf.active_start:]
        for hit in hits:
            buf.seen.discard((hit.rule_id, hit.event.id))
        del buf.hits[buf.active_start:]
        # retidos passam a ser a janela ativa do hit mais recente
        # restante (um atrasado pode completar essa janela)
        self._rebuild(buf)
        self._forget_if_empty(buf_key, buf)
        return hits

    def _forget_if_empty(self, buf_key: tuple, buf: _Buffer) -> None:
        if not len(buf):
            self._buffers.pop(buf_key, None)
            self._seen.pop(buf_key, None)

    def _sweep(self) -> None:
        """Evicta grupos/cooldowns expirados pelo watermark (amortizado).

        Grupo cujo hit mais recente está >2 janelas atrás do watermark
        não casa com nenhum evento futuro em ordem (e evento mais
        atrasado que isso está além da retenção de 2 janelas); cooldown
        vencido não suprime evento futuro em ordem. Sem isso, grupos
        distintos cresciam para sempre na memória.
        """
        if self._watermark is None:
            return
        watermark = self._watermark
        dead = [key for key, buf in self._buffers.items()
                if not len(buf) or buf.hits[-1].ts
                < watermark - 2 * buf.compiled.window]
        for key in dead:
            del self._buffers[key]
            self._seen.pop(key, None)
        expired = [key for key, until in self._cooldown_until.items()
                   if until <= watermark]
        for key in expired:
            del self._cooldown_until[key]

    def feed(self, rule_id: str, event: Event) -> list[Alert]:
        """Registra o acerto nas janelas dos grupos afetados e devolve os alertas de correlação disparados."""
        if not isinstance(event, Event):
            raise TypeError(
                f"Correlator.feed exige Event, não {type(event).__name__}")
        if not isinstance(rule_id, str) or not rule_id:
            raise TypeError("Correlator.feed exige rule_id texto não vazio")
        event_ts = _ts(event)
        if self._watermark is None or event_ts > self._watermark:
            self._watermark = event_ts
        alerts: list[Alert] = []
        for compiled in self._by_rule_id.get(rule_id, ()):
            rule, window = compiled.rule, compiled.window
            key_values = tuple(event.get(name) for name in compiled.group_by)
            # valor de grupo pode ser lista/dict (unhashable): chave canônica
            buf_key = (rule.id, tuple(_canon(v) for v in key_values))
            buf = self._buffers.get(buf_key)
            if buf is None:
                buf = self._buffers[buf_key] = _Buffer(compiled)
                self._seen[buf_key] = buf.seen
            # mesmo evento reentregue (mesmo id+regra) não conta 2x
            if (rule_id, event.id) in buf.seen:
                continue
            buf.seen.add((rule_id, event.id))
            self._seq += 1
            value = None
            if compiled.kind == "value_count":
                raw = event.get(compiled.field)
                value = _canon(raw) if raw is not None else None
            hit = _Hit(rule_id, event, event_ts, self._seq, value)
            newest_ts = buf.newest_ts
            if newest_ts is None or event_ts >= newest_ts:
                # caminho rápido (em ordem): append + expira a janela ativa
                buf.hits.append(hit)
                cutoff = event_ts - window
                while buf.hits[buf.active_start].ts < cutoff:
                    self._struct_remove(buf, buf.hits[buf.active_start])
                    buf.active_start += 1
                self._struct_add(buf, hit)
                self._cap_and_prune(buf, event_ts)
                if event_ts < self._cooldown_until.get(buf_key, event_ts):
                    continue
                if self._threshold_active(buf):
                    hits = self._consume_active(buf_key, buf)
                    alerts.append(self._make_alert(
                        rule, hits, list(compiled.group_by), key_values))
                    self._cooldown_until[buf_key] = event_ts + window
            else:
                # Evento atrasado: avalia a janela ancorada nele (cluster
                # passado que ele completa; hit futuro não conta nem é
                # consumido) e a ancorada no hit mais recente (atrasado
                # que completa a janela atual).
                pos = bisect.bisect_right(
                    buf.hits, (event_ts, hit.seq), lo=buf.head,
                    key=lambda h: (h.ts, h.seq))
                buf.hits.insert(pos, hit)
                if event_ts >= newest_ts - window:
                    self._struct_add(buf, hit, insort=True)
                else:
                    buf.active_start += 1
                while len(buf) > MAX_HITS_PER_GROUP:
                    self._drop_oldest(buf)
                # janela do atrasado é calculada antes da poda (como no
                # caminho original): hit muito velho ainda pode completar
                # o cluster passado dele
                lo = bisect.bisect_left(
                    buf.hits, event_ts - window, lo=buf.head,
                    key=lambda h: h.ts)
                hi = bisect.bisect_right(
                    buf.hits, event_ts, lo=buf.head, key=lambda h: h.ts)
                late_hits = buf.hits[lo:hi]
                prune_before = newest_ts - 2 * window
                while len(buf) and buf.hits[buf.head].ts < prune_before:
                    self._drop_oldest(buf)
                if event_ts >= self._cooldown_until.get(buf_key, event_ts) \
                        and self._threshold_hits(compiled, late_hits):
                    consumed = {id(h) for h in late_hits}
                    for h in late_hits:
                        buf.seen.discard((h.rule_id, h.event.id))
                    buf.hits = [h for h in buf.hits[buf.head:]
                                if id(h) not in consumed]
                    buf.head = 0
                    self._rebuild(buf)
                    alerts.append(self._make_alert(
                        rule, late_hits, list(compiled.group_by), key_values))
                    self._cooldown_until[buf_key] = event_ts + window
                    self._forget_if_empty(buf_key, buf)
                elif newest_ts >= self._cooldown_until.get(buf_key, newest_ts) \
                        and self._threshold_active(buf):
                    hits = self._consume_active(buf_key, buf)
                    alerts.append(self._make_alert(
                        rule, hits, list(compiled.group_by), key_values))
                    self._cooldown_until[buf_key] = newest_ts + window
        # Eviction amortizada: varredura a cada max(1024, grupos/4)
        # feeds (custo O(grupos) diluído), ou logo após um salto do
        # watermark >2 janelas (grupos velhos expiram de uma vez).
        self._feeds_since_sweep += 1
        groups = len(self._buffers) + len(self._cooldown_until)
        jumped = self._last_sweep_watermark is not None and \
            self._watermark - self._last_sweep_watermark > 2 * self._max_window
        if self._feeds_since_sweep >= max(1024, groups // 4) or \
                (jumped and self._feeds_since_sweep >= 256):
            self._feeds_since_sweep = 0
            self._last_sweep_watermark = self._watermark
            self._sweep()
        return alerts

    def _threshold_met(self, rule: Rule, hits: list[_Hit]) -> bool:
        """Diz se os acertos da janela atingem o limiar (contagem, valores distintos ou ordem temporal)."""
        return self._threshold_hits(self._compile(rule), hits)

    @staticmethod
    def _make_alert(rule: Rule, hits: list[_Hit], group_by: list[str], key_values: tuple) -> Alert:
        """Monta o Alert de correlação com contagem, janela, grupo e valores distintos no contexto."""
        corr = rule.correlation or {}
        last = hits[-1].event
        context: dict[str, Any] = {
            "count": len(hits),
            "timespan": str(corr.get("timespan", "5m")),
            "first_seen": hits[0].ts.isoformat(),
            "last_seen": hits[-1].ts.isoformat(),
            "user.name": last.get("user.name"),
            "source.ip": last.get("source.ip"),
            "destination.ip": last.get("destination.ip"),
            "host.name": last.get("host.name"),
            "process.name": last.get("process.name"),
            "network.bytes": last.get("network.bytes"),
            "url.full": last.get("url.full"),
            "url.domain": last.get("url.domain"),
            "email.from.address": last.get("email.from.address"),
            "file.name": last.get("file.name"),
            "cloud.provider": last.get("cloud.provider"),
            "cloud.region": last.get("cloud.region"),
            "event.action": last.get("event.action"),
        }
        if corr.get("field"):
            context["distinct_values"] = sorted(
                {str(v) for h in hits
                 if (v := h.event.get(corr["field"])) is not None}
            )
        return Alert(
            rule_id=rule.id,
            title=rule.title,
            severity=rule.level,
            event_ids=[h.event.id for h in hits],
            group_key=dict(zip(group_by, key_values)),
            tags=list(rule.tags),
            description=rule.description,
            context=context,
            created_at=hits[-1].ts,
            kind="correlation",
        )
