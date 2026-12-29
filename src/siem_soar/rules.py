"""Motor de regras estilo Sigma (implementação original).

Formato YAML aceito (subconjunto próprio, documentado no relatório):

    id: auth-falha-001
    title: Falha de autenticação
    level: medium            # informational|low|medium|high|critical
    logsource: {product: windows, service: security}
    detection:
      selection:
        event.action: logon
        event.outcome: failure
      filter:
        user.name|endswith: $
      condition: selection and not filter
    tags: [attack.credential_access, attack.t1110]

Modificadores de campo: contains, startswith, endswith, re, in,
gt, gte, lt, lte, exists, cidr. Sem modificador: igualdade
(case-insensitive p/ texto, com curingas ``*`` e ``?``).
Valor em lista = OR. Vários campos numa seleção = AND.
Seleção em lista de mapas = OR de ANDs.
Condição: nomes de seleções com and/or/not/parênteses e
``1 of sel_*`` / ``all of sel_*`` / ``1 of them`` / ``all of them``.
"""
from __future__ import annotations

import fnmatch
import ipaddress
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable

import yaml

from .models import Alert, Event


class RuleError(ValueError):
    """Erro de validação, matching ou condição de regra."""


# ---------------------------------------------------------------- matching
def _as_text(value: Any) -> str:
    """Converte valor em texto para comparação (None vira string vazia)."""
    return "" if value is None else str(value)


def match_value(actual: Any, expected: Any, modifier: str | None,
                _depth: int = 0) -> bool:
    """Compara valor do evento com o esperado conforme o modificador (eq/contains/re/in/cidr etc.); lista é OR."""
    if modifier == "exists":
        return (actual is not None) == bool(expected)
    if actual is None or _depth > 50:  # lista aninhada hostil não casa
        return False
    if isinstance(actual, (list, tuple, set)):
        # campos ECS em lista (event.category, threat.tactic.name...):
        # casa se qualquer elemento casar — sem isto regra sobre
        # categoria nunca disparava (comparava "['ot']" com "ot").
        return any(match_value(item, expected, modifier, _depth + 1)
                   for item in actual)
    if isinstance(expected, list) and modifier != "in":
        return any(match_value(actual, item, modifier, _depth + 1)
                   for item in expected)
    if modifier in (None, "eq"):
        if isinstance(expected, str) and ("*" in expected or "?" in expected):
            return fnmatch.fnmatchcase(_as_text(actual).lower(), expected.lower())
        # bool antes de número: em Python bool é subclasse de int (True == 1)
        if isinstance(expected, bool) or isinstance(actual, bool):
            return actual is expected or _as_text(actual).lower() == _as_text(expected).lower()
        if isinstance(expected, (int, float)) and isinstance(actual, (int, float)):
            return float(actual) == float(expected)
        return _as_text(actual).lower() == _as_text(expected).lower()
    if modifier == "contains":
        return _as_text(expected).lower() in _as_text(actual).lower()
    if modifier == "startswith":
        return _as_text(actual).lower().startswith(_as_text(expected).lower())
    if modifier == "endswith":
        return _as_text(actual).lower().endswith(_as_text(expected).lower())
    if modifier == "re":
        pattern = str(expected)
        if len(pattern) > 1000:
            raise RuleError("regex de regra acima de 1000 caracteres")
        try:
            compiled = re.compile(pattern, re.IGNORECASE)
        except re.error as exc:  # SEC1-07: erro de regra, nunca re.error cru
            raise RuleError(f"regex inválida na regra: {pattern!r}: {exc}") from exc
        return compiled.search(_as_text(actual)) is not None
    if modifier == "in":
        options = expected if isinstance(expected, list) else [expected]
        return any(match_value(actual, opt, None, _depth + 1) for opt in options)
    if modifier in ("gt", "gte", "lt", "lte"):
        try:
            a, b = float(actual), float(expected)  # type: ignore[arg-type]
        except (TypeError, ValueError):
            return False
        return {"gt": a > b, "gte": a >= b, "lt": a < b, "lte": a <= b}[modifier]
    if modifier == "cidr":
        try:
            return ipaddress.ip_address(_as_text(actual)) in ipaddress.ip_network(
                str(expected), strict=False
            )
        except ValueError:
            return False
    raise RuleError(f"modificador desconhecido: {modifier!r}")


def match_selection(event: Event, selection: Any, _depth: int = 0) -> bool:
    """Avalia uma seleção contra o evento: campos em AND, lista de mapas em OR."""
    if _depth > 20:  # seleção aninhada hostil não estoura a pilha
        raise RuleError("seleção aninhada demais (>20)")
    if isinstance(selection, list):  # OR de mapas
        return any(match_selection(event, item, _depth + 1) for item in selection)
    if not isinstance(selection, dict):
        raise RuleError(f"seleção inválida: {selection!r}")
    for spec, expected in selection.items():
        parts = str(spec).split("|")
        field_name, modifiers = parts[0], parts[1:]
        if len(modifiers) > 1:
            raise RuleError(f"apenas 1 modificador suportado: {spec!r}")
        if not match_value(event.get(field_name), expected, modifiers[0] if modifiers else None):
            return False
    return True


# ---------------------------------------------------------------- condição
_TOKEN = re.compile(r"\(|\)|[A-Za-z0-9_*.\-]+")


def eval_condition(condition: str, results: dict[str, bool]) -> bool:
    """Avalia a condição sem eval(): parser recursivo próprio, com limites."""
    if condition and len(condition) > 10_000:
        raise RuleError("condição acima de 10000 caracteres")
    tokens = _TOKEN.findall(condition or "")
    if not tokens:
        raise RuleError("condição vazia")
    if len(tokens) > 1000:  # SEC1-07: condição hostil não estoura a pilha
        raise RuleError("condição com tokens demais (>1000)")
    pos = 0

    def peek() -> str | None:
        """Próximo token da condição, sem consumir (None no fim)."""
        return tokens[pos] if pos < len(tokens) else None

    def take() -> str:
        """Consome e devolve o próximo token da condição."""
        nonlocal pos
        tok = tokens[pos]
        pos += 1
        return tok

    def parse_or(depth: int = 0) -> bool:
        """Parseia expressões ligadas por or (menor precedência)."""
        value = parse_and(depth)
        while (peek() or "").lower() == "or":
            take()
            value = parse_and(depth) or value
        return value

    def parse_and(depth: int = 0) -> bool:
        """Parseia expressões ligadas por and."""
        value = parse_not(depth)
        while (peek() or "").lower() == "and":
            take()
            value = parse_not(depth) and value
        return value

    def parse_not(depth: int = 0) -> bool:
        """Parseia nots (iterativo: 'not '*3000 não recursa) + átomo."""
        negations = 0
        while (peek() or "").lower() == "not":
            take()
            negations += 1
        value = parse_atom(depth)
        return (not value) if negations % 2 else value

    def parse_atom(depth: int = 0) -> bool:
        """Parseia átomo: parênteses, 1/all of ... ou nome de seleção."""
        if depth > 50:
            raise RuleError("condição aninhada demais (>50 parênteses)")
        tok = peek()
        if tok is None:
            raise RuleError(f"condição incompleta: {condition!r}")
        if tok == "(":
            take()
            value = parse_or(depth + 1)
            if peek() != ")":
                raise RuleError(f"parêntese não fechado: {condition!r}")
            take()
            return value
        low = tok.lower()
        if low in ("1", "all"):  # 1 of sel_* | all of them
            take()
            if (peek() or "").lower() != "of":
                raise RuleError(f"esperado 'of' em: {condition!r}")
            take()
            pattern = take() if peek() else ""
            names = (
                list(results)
                if pattern.lower() == "them"
                else [n for n in results if fnmatch.fnmatchcase(n, pattern)]
            )
            if not names:
                raise RuleError(f"nenhuma seleção casa com {pattern!r}")
            hits = [results[n] for n in names]
            return any(hits) if low == "1" else all(hits)
        take()
        if tok not in results:
            raise RuleError(f"seleção desconhecida na condição: {tok!r}")
        return results[tok]

    value = parse_or()
    if pos != len(tokens):
        raise RuleError(f"tokens excedentes na condição: {condition!r}")
    return value


# ---------------------------------------------------------------- regra
@dataclass
class Rule:
    """Regra de detecção estilo Sigma ou de correlação, com logsource, seleções e tags."""
    id: str
    title: str
    level: str = "medium"
    description: str = ""
    logsource: dict[str, Any] = field(default_factory=dict)
    detection: dict[str, Any] = field(default_factory=dict)
    tags: list[str] = field(default_factory=list)
    correlation: dict[str, Any] | None = None
    falsepositives: list[str] = field(default_factory=list)
    raw: dict[str, Any] = field(default_factory=dict)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "Rule":
        """Valida e constrói Rule de dict YAML (exige id/title e condition, salvo correlação)."""
        if not isinstance(data, dict) or "id" not in data or "title" not in data:
            raise RuleError(f"regra sem id/title: {str(data)[:120]}")
        detection = data.get("detection") or {}
        if not data.get("correlation") and "condition" not in detection:
            raise RuleError(f"regra {data['id']}: detection.condition ausente")
        return cls(
            id=str(data["id"]),
            title=str(data["title"]),
            level=str(data.get("level", "medium")).lower(),
            description=str(data.get("description", "")),
            logsource=data.get("logsource") or {},
            detection=detection,
            tags=list(data.get("tags") or []),
            correlation=data.get("correlation"),
            falsepositives=list(data.get("falsepositives") or []),
            raw=data,
        )

    @property
    def is_correlation(self) -> bool:
        """True se a regra é de correlação temporal (tem bloco correlation)."""
        return bool(self.correlation)

    def matches_logsource(self, event: Event) -> bool:
        """True se os campos de logsource presentes no evento casam com os da regra."""
        for key, expected in self.logsource.items():
            actual = event.get(f"logsource.{key}") or event.get(key)
            if actual is not None and not match_value(actual, expected, None):
                return False
        return True

    def match(self, event: Event) -> bool:
        """True se o evento casa com logsource e com a condição das seleções (correlação nunca casa direto)."""
        if self.is_correlation or not self.matches_logsource(event):
            return False
        # só mapa/lista é seleção; escalar em detection é metadado de
        # formato externo (ex.: timeframe Sigma não convertido) e nunca
        # pode derrubar o motor com "seleção inválida" em runtime.
        selections = {
            name: match_selection(event, sel)
            for name, sel in self.detection.items()
            if name != "condition" and isinstance(sel, (dict, list))
        }
        return eval_condition(str(self.detection["condition"]), selections)

    def alert_for(self, event: Event) -> Alert:
        """Monta o Alert de detecção da regra para o evento, com contexto básico."""
        return Alert(
            rule_id=self.id,
            title=self.title,
            severity=self.level,
            event_ids=[event.id],
            tags=list(self.tags),
            description=self.description,
            context={name: event.get(name) for name in (
                "user.name", "source.ip", "destination.ip",
                "destination.port", "host.name", "event.action",
                "event.category", "process.name", "process.command_line",
                "file.name", "url.full", "url.domain",
                "email.from.address", "network.bytes", "cloud.provider",
                "cloud.region", "threat.indicator.value")},
            created_at=event.timestamp,
        )


# ------------------------------------------------------- importação Sigma
_AGG_COND = re.compile(r"^count\(\s*([\w.]*)\s*\)\s*(>=|>)\s*(\d+)$")


def _expand_imported_doc(doc: dict[str, Any]) -> list[dict[str, Any]]:
    """Converte doc importado (dialeto Sigma/vendor) p/ o formato do motor.

    Sem agregação Sigma: só herda ``level`` de ``severity`` quando
    o doc usa o nome Sigma. Com condição de agregação
    ``count(campo) > N`` (com ou sem ``timeframe``; formato que quebrava o motor com
    ``RuleError: seleção inválida: '5m'``), desdobra em DUAS regras do
    formato nativo: a regra-base (seleção pura) e a regra de correlação
    (``correlation: event_count``, ``timespan`` = timeframe, agrupada
    pelo campo contado — é o que os títulos/descrições do pacote dizem:
    "para a mesma conta", "por host", "do mesmo IP"). Com
    ``followed_by``, vira ``temporal_ordered`` (base + regra de sucesso);
    o limiar de contagem não é expressível nesse tipo e é registrado no
    ``raw`` da correlação como ``ori_conversion_note``.
    """
    doc = dict(doc)
    if "level" not in doc and doc.get("severity"):
        doc["level"] = doc["severity"]
    detection = doc.get("detection") or {}
    condition = str(detection.get("condition") or "").strip()
    has_agg = bool(_AGG_COND.match(condition)) or "followed_by" in detection
    if "timeframe" not in detection and not has_agg:
        return [doc]
    rule_id = str(doc.get("id"))
    # agregação sem timeframe explícito: janela padrão do motor (5m),
    # registrada na nota de conversão da regra gerada.
    timeframe = detection.get("timeframe") or "5m"
    selections = {k: v for k, v in detection.items()
                  if k not in ("condition", "timeframe", "followed_by")}
    if len(selections) != 1:
        raise RuleError(
            f"{rule_id}: agregação Sigma com {len(selections)} seleções "
            "não suportada na importação")
    sel_name, sel_body = next(iter(selections.items()))
    base = dict(doc)
    base["detection"] = {sel_name: sel_body, "condition": sel_name}
    corr = dict(doc)
    corr.pop("detection", None)
    corr["id"] = f"{rule_id}-corr"
    followed_by = detection.get("followed_by")
    if followed_by is not None:
        success = dict(doc)
        success["id"] = f"{rule_id}-success"
        success["title"] = f"{doc.get('title', rule_id)} (sucesso)"
        success["detection"] = {"selection": followed_by,
                                "condition": "selection"}
        corr["correlation"] = {
            "type": "temporal_ordered",
            "rules": [rule_id, success["id"]],
            "group_by": [],
            "timespan": timeframe,
        }
        corr["ori_conversion_note"] = (
            f"condição original {condition!r}: limiar de contagem não "
            "expressível em temporal_ordered; convertida a sequência "
            "falha->sucesso na janela")
        return [base, success, corr]
    m = _AGG_COND.match(condition)
    if not m:
        raise RuleError(
            f"{rule_id}: condição de agregação Sigma não suportada na "
            f"importação: {condition!r}")
    counted, op, num = m.group(1), m.group(2), int(m.group(3))
    corr["correlation"] = {
        "type": "event_count",
        "rules": [rule_id],
        # count(events|files|failures) conta eventos (balde único);
        # count(campo) agrupa pelo campo, como dizem as descrições.
        "group_by": [] if counted in ("", "events", "files", "failures")
        else [counted],
        "timespan": timeframe,
        "threshold": {"gt": num} if op == ">" else {"gte": num},
    }
    if "timeframe" not in detection:
        corr["ori_conversion_note"] = (
            "agregação sem timeframe no original; aplicada a janela "
            "padrão do motor (5m)")
    return [base, corr]


def load_rules(paths: Iterable[str | Path]) -> list[Rule]:
    """Carrega regras YAML de arquivos/diretórios, recusando id duplicado e ignorando formatos legados."""
    rules: list[Rule] = []
    seen: set[str] = set()
    for path in paths:
        p = Path(path)
        files = sorted(p.rglob("*.y*ml")) if p.is_dir() else [p]
        for file in files:
            try:
                docs = list(yaml.safe_load_all(file.read_text(encoding="utf-8")))
            except yaml.YAMLError as exc:
                raise RuleError(f"{file}: YAML inválido: {exc}") from exc
            for doc in docs:
                if not doc:
                    continue
                # ignora arquivos legados de outro formato (sem id/detection)
                if not isinstance(doc, dict) or "id" not in doc:
                    continue
                for expanded in _expand_imported_doc(doc):
                    rule = Rule.from_dict(expanded)
                    if rule.id in seen:
                        raise RuleError(f"id de regra duplicado: {rule.id} ({file})")
                    seen.add(rule.id)
                    rules.append(rule)
    return rules
