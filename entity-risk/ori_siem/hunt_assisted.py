"""ORI SIEM — hunting assistido por hipótese (implementação original).

Conceito público de referência: caça guiada por hipótese/técnica e biblioteca de
consultas (guias de investigação e construtores de consulta de SIEMs/XDRs de mercado).
Implementação própria: catálogo de playbooks escritos para o ORI, DSL de filtros
própria (operadores fechados, sem linguagem de terceiros) e executor local com
veredito determinístico.
"""
from __future__ import annotations

import ipaddress
import re
import unicodedata
from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any, Iterable, Optional

from .models import Hypothesis, iso, parse_ts

MAX_PATTERN_LENGTH = 200
_NESTED_QUANTIFIER = re.compile(r"\([^)]*[+*][^)]*\)\s*[+*]")

OPERATORS = ("eq", "ne", "in", "not_in", "contains", "startswith", "endswith",
             "gt", "lt", "gte", "lte", "regex", "cidr", "exists")


def normalize_text(text: str) -> str:
    """Minúsculas, sem diacríticos e com espaços colapsados.

    Torna a inferência insensível a acento e caixa: 'Falha de autenticação'
    e 'falha de autenticacao' produzem a mesma forma normalizada.
    """
    decomposed = unicodedata.normalize("NFKD", str(text))
    stripped = "".join(ch for ch in decomposed if not unicodedata.combining(ch))
    return " ".join(stripped.lower().split())


@dataclass(frozen=True)
class Filter:
    field: str
    op: str
    value: Any = None

    def __post_init__(self):
        if self.op not in OPERATORS:
            raise ValueError(f"operador não suportado: {self.op!r}")
        if self.op == "regex":
            if not isinstance(self.value, str) or len(self.value) > MAX_PATTERN_LENGTH:
                raise ValueError("regex inválida ou acima do limite de tamanho")
            if _NESTED_QUANTIFIER.search(self.value):
                raise ValueError("regex com quantificador aninhado é recusada")

    def to_dict(self) -> dict:
        return {"field": self.field, "op": self.op, "value": self.value}


def as_event_dict(event) -> dict:
    if isinstance(event, dict):
        return event
    return {
        "event_id": event.event_id,
        "ts": event.ts,
        "summary": event.summary,
        "dataset": event.dataset,
        "entities": [r.key for r in event.entities],
        "fields": dict(event.fields),
    }


def get_field(event: dict, path: str):
    for source in (event.get("fields", {}), event):
        current = source
        found = True
        for part in path.split("."):
            if isinstance(current, dict) and part in current:
                current = current[part]
            else:
                found = False
                break
        if found:
            return current
    return None


def _numeric(value):
    try:
        return float(value)
    except (TypeError, ValueError):
        return None


def match_filter(event: dict, flt: Filter) -> bool:
    value = get_field(event, flt.field)
    if flt.op == "exists":
        wanted = True if flt.value is None else bool(flt.value)
        return (value is not None) == wanted
    if value is None:
        return False
    if flt.op == "eq":
        return value == flt.value
    if flt.op == "ne":
        return value != flt.value
    if flt.op == "in":
        return value in flt.value
    if flt.op == "not_in":
        return value not in flt.value
    if flt.op == "contains":
        return str(flt.value).lower() in str(value).lower()
    if flt.op == "startswith":
        return str(value).lower().startswith(str(flt.value).lower())
    if flt.op == "endswith":
        return str(value).lower().endswith(str(flt.value).lower())
    if flt.op in ("gt", "lt", "gte", "lte"):
        left, right = _numeric(value), _numeric(flt.value)
        if left is None or right is None:
            return False
        return {"gt": left > right, "lt": left < right,
                "gte": left >= right, "lte": left <= right}[flt.op]
    if flt.op == "regex":
        return re.search(flt.value, str(value)) is not None
    if flt.op == "cidr":
        try:
            return ipaddress.ip_address(str(value)) in ipaddress.ip_network(str(flt.value), strict=False)
        except ValueError:
            return False
    return False


@dataclass
class HuntQuery:
    query_id: str
    dataset: str
    filters: list[Filter] = field(default_factory=list)
    description: str = ""
    window_minutes: int = 1440
    group_by: str = ""
    having_min_count: int = 0
    min_hits: int = 1

    def to_dict(self) -> dict:
        return {
            "query_id": self.query_id, "dataset": self.dataset,
            "filters": [f.to_dict() for f in self.filters], "description": self.description,
            "window_minutes": self.window_minutes, "group_by": self.group_by,
            "having_min_count": self.having_min_count, "min_hits": self.min_hits,
        }


@dataclass
class HuntPlan:
    plan_id: str
    hypothesis: Hypothesis
    technique: str
    tactic: str
    name: str
    objective: str
    queries: list[HuntQuery]
    success_criteria: str
    expected_evidence: list[str]
    pitfalls: list[str]
    required_datasets: list[str]
    effort: str

    def to_dict(self) -> dict:
        return {
            "plan_id": self.plan_id, "hypothesis": self.hypothesis.to_dict(),
            "technique": self.technique, "tactic": self.tactic, "name": self.name,
            "objective": self.objective, "queries": [q.to_dict() for q in self.queries],
            "success_criteria": self.success_criteria, "expected_evidence": self.expected_evidence,
            "pitfalls": self.pitfalls, "required_datasets": self.required_datasets, "effort": self.effort,
        }


@dataclass
class QueryResult:
    query_id: str
    dataset: str
    matched: int
    groups: dict[str, int]
    verdict: str
    description: str = ""

    def to_dict(self) -> dict:
        return {"query_id": self.query_id, "dataset": self.dataset, "matched": self.matched,
                "groups": self.groups, "verdict": self.verdict, "description": self.description}


@dataclass
class HuntResult:
    plan_id: str
    verdict: str
    query_results: list[QueryResult]
    notes: list[str]
    plan: Optional[HuntPlan] = None

    def to_dict(self) -> dict:
        data = {
            "plan_id": self.plan_id,
            "verdict": self.verdict,
            "query_results": [q.to_dict() for q in self.query_results],
            "notes": self.notes,
        }
        if self.plan is not None:
            descriptions = {q.query_id: q.description for q in self.plan.queries}
            data["technique"] = self.plan.technique
            data["tactic"] = self.plan.tactic
            data["name"] = self.plan.name
            data["success_criteria"] = self.plan.success_criteria
            data["plan"] = self.plan.to_dict()
            data["queries"] = [
                {**qr.to_dict(), "description": qr.description or descriptions.get(qr.query_id, "")}
                for qr in self.query_results
            ]
        return data


# Catálogo original do ORI: descrições e consultas escritas para este projeto.
PLAYBOOKS: dict[str, dict] = {
    "T1110": {
        "name": "Força bruta ou pulverização de credenciais",
        "tactic": "credential-access",
        "objective": "Verificar se um usuário ou IP acumulou falhas de autenticação em janela curta e se houve sucesso logo depois.",
        "datasets": ["auth"],
        "queries": [
            {"dataset": "auth", "description": "Falhas por usuário na janela curta",
             "filters": [("result", "eq", "failure")], "group_by": "user",
             "having_min_count": 5, "window_minutes": 240, "min_hits": 1},
            {"dataset": "auth", "description": "Falhas por IP de origem",
             "filters": [("result", "eq", "failure")], "group_by": "src_ip",
             "having_min_count": 8, "window_minutes": 240, "min_hits": 1},
            {"dataset": "auth", "description": "Sucesso de autenticação na janela",
             "filters": [("result", "eq", "success")], "window_minutes": 240, "min_hits": 1},
        ],
        "success_criteria": "Algum grupo atingir a contagem mínima e existir sucesso na mesma janela.",
        "evidence": ["Sequência de falhas por usuário", "IP de origem comum", "Sucesso após a rajada"],
        "pitfalls": ["Conta de serviço com senha expirada gera rajada legítima",
                     "Janela curta esconde pulverização lenta"],
        "effort": "baixo",
    },
    "T1078": {
        "name": "Uso de conta válida fora do padrão",
        "tactic": "initial-access",
        "objective": "Identificar contas legítimas usadas em contexto atípico (fora de horário, IP externo, conta de serviço interativa).",
        "datasets": ["auth"],
        "queries": [
            {"dataset": "auth", "description": "Sucesso de conta de serviço em sessão interativa",
             "filters": [("result", "eq", "success"), ("logon_type", "eq", "interactive")],
             "window_minutes": 1440, "min_hits": 1},
            {"dataset": "auth", "description": "Sucesso com origem fora da faixa corporativa",
             "filters": [("result", "eq", "success"), ("src_ip", "cidr", "203.0.113.0/24")],
             "window_minutes": 1440, "min_hits": 1},
        ],
        "success_criteria": "Ao menos um evento que combine conta válida e contexto atípico.",
        "evidence": ["Conta usada", "Tipo de logon", "IP de origem"],
        "pitfalls": ["Viagem do usuário legítimo pode parecer origem externa"],
        "effort": "baixo",
    },
    "T1543": {
        "name": "Criação de serviço ou tarefa de persistência",
        "tactic": "persistence",
        "objective": "Procurar criação de serviço ou tarefa agendada em host crítico.",
        "datasets": ["process"],
        "queries": [
            {"dataset": "process", "description": "Criação de serviço registrada no telemetria de processo",
             "filters": [("action", "eq", "service_create")], "window_minutes": 1440, "min_hits": 1},
        ],
        "success_criteria": "Existir ao menos um evento de criação de serviço na janela.",
        "evidence": ["Nome do serviço", "Processo pai", "Host"],
        "pitfalls": ["Instalação legítima de software gera o mesmo evento"],
        "effort": "médio",
    },
    "T1003": {
        "name": "Acesso a credencial em memória",
        "tactic": "credential-access",
        "objective": "Detectar leitura de memória de processo sensível por processo não esperado.",
        "datasets": ["process"],
        "queries": [
            {"dataset": "process", "description": "Leitura de memória de processo sensível",
             "filters": [("action", "eq", "memory_read")], "window_minutes": 1440, "min_hits": 1},
        ],
        "success_criteria": "Ao menos uma leitura de memória sensível na janela.",
        "evidence": ["Processo acessador", "Processo alvo", "Usuário"],
        "pitfalls": ["Ferramentas de backup e inventário também leem memória"],
        "effort": "médio",
    },
    "T1041": {
        "name": "Exfiltração por canal existente",
        "tactic": "exfiltration",
        "objective": "Medir volume de saída anômalo de host crítico na janela.",
        "datasets": ["network", "file"],
        "queries": [
            {"dataset": "network", "description": "Saída acima de 100 MB",
             "filters": [("bytes_out", "gte", 100000000)], "window_minutes": 1440, "min_hits": 1},
            {"dataset": "file", "description": "Transferência de arquivo acima de 100 MB",
             "filters": [("bytes_out", "gte", 100000000)], "window_minutes": 1440, "min_hits": 1},
        ],
        "success_criteria": "Algum evento de saída acima do limiar.",
        "evidence": ["Volume", "Destino", "Host e usuário"],
        "pitfalls": ["Backup e sincronização de arquivos geram volume legítimo"],
        "effort": "médio",
    },
    "T1071": {
        "name": "Comunicação com comando e controle",
        "tactic": "command-and-control",
        "objective": "Buscar resolução ou conexão para destino externo suspeito.",
        "datasets": ["dns", "network"],
        "queries": [
            {"dataset": "dns", "description": "Consulta a domínio de reputação suspeita",
             "filters": [("query", "endswith", ".invalid")], "window_minutes": 1440, "min_hits": 1},
            {"dataset": "network", "description": "Conexão para IP de reputação suspeita",
             "filters": [("dst_ip", "cidr", "203.0.113.0/24")], "window_minutes": 1440, "min_hits": 1},
        ],
        "success_criteria": "Ao menos um destino suspeito contatado na janela.",
        "evidence": ["Domínio ou IP", "Host", "Processo originador"],
        "pitfalls": ["CDN e telemetria de fornecedor podem cair em faixa semelhante"],
        "effort": "médio",
    },
    "T1087": {
        "name": "Descoberta de contas e recursos",
        "tactic": "discovery",
        "objective": "Identificar enumeração de contas ou consulta em massa a diretório.",
        "datasets": ["process", "cloud_audit"],
        "queries": [
            {"dataset": "process", "description": "Processo com ação de enumeração",
             "filters": [("action", "eq", "directory_enum")], "window_minutes": 1440, "min_hits": 1},
        ],
        "success_criteria": "Existir ao menos uma enumeração registrada.",
        "evidence": ["Processo", "Host", "Usuário"],
        "pitfalls": ["Ferramentas de inventário fazem enumeração legítima"],
        "effort": "baixo",
    },
    "T1046": {
        "name": "Varredura de portas e serviços",
        "tactic": "reconnaissance",
        "objective": "Detectar um mesmo IP de origem contatando muitos destinos/portas.",
        "datasets": ["network"],
        "queries": [
            {"dataset": "network", "description": "Muitas conexões do mesmo IP de origem",
             "filters": [("action", "eq", "connect")], "group_by": "src_ip",
             "having_min_count": 10, "window_minutes": 1440, "min_hits": 1},
        ],
        "success_criteria": "Um IP de origem acima da contagem mínima de conexões.",
        "evidence": ["IP de origem", "Contagem", "Destinos"],
        "pitfalls": ["Scanner de inventário autorizado gera o mesmo padrão"],
        "effort": "baixo",
    },
}

KEYWORD_TECHNIQUES: tuple[tuple[tuple[str, ...], str], ...] = (
    (("força bruta", "brute", "falha de autenticação", "falhas de autenticação", "senha", "pulverização"), "T1110"),
    (("conta de serviço", "conta privilegiada", "acesso válido", "vpn", "login válido"), "T1078"),
    (("serviço", "service", "cron", "tarefa agendada", "persistência"), "T1543"),
    (("memória", "lsass", "credencial em memória", "dump de credencial"), "T1003"),
    (("exfiltração", "upload", "transferência", "envio externo"), "T1041"),
    (("comando e controle", "c2", "beacon", "domínio suspeito", "ip externo"), "T1071"),
    (("ldap", "enumeração", "descoberta", "discovery"), "T1087"),
    (("portas", "port scan", "varredura de portas"), "T1046"),
)

# Palavras-chave normalizadas uma única vez (sem acento, minúsculas).
_NORMALIZED_KEYWORDS: tuple[tuple[tuple[str, ...], str], ...] = tuple(
    (tuple(normalize_text(word) for word in words), technique)
    for words, technique in KEYWORD_TECHNIQUES
)


class HuntPlanner:
    def __init__(self, playbooks: Optional[dict[str, dict]] = None):
        self.playbooks = playbooks if playbooks is not None else PLAYBOOKS

    @staticmethod
    def infer_technique(text: str) -> str:
        low = normalize_text(text)
        for words, technique in _NORMALIZED_KEYWORDS:
            if any(word and word in low for word in words):
                return technique
        return ""

    def plan(self, hypothesis: Hypothesis, plan_id: str = "HP-001") -> HuntPlan:
        technique = hypothesis.technique or self.infer_technique(hypothesis.text)
        playbook = self.playbooks.get(technique)
        if playbook is None:
            return self._generic_plan(hypothesis, technique, plan_id)

        queries: list[HuntQuery] = []
        for index, spec in enumerate(playbook["queries"], start=1):
            filters = [Filter(f, o, v) for f, o, v in spec.get("filters", [])]
            queries.append(HuntQuery(
                query_id=f"{plan_id}-Q{index}",
                dataset=spec["dataset"],
                filters=filters,
                description=spec.get("description", ""),
                window_minutes=int(spec.get("window_minutes", hypothesis.window_minutes)),
                group_by=spec.get("group_by", ""),
                having_min_count=int(spec.get("having_min_count", 0)),
                min_hits=int(spec.get("min_hits", 1)),
            ))
        return HuntPlan(
            plan_id=plan_id, hypothesis=hypothesis, technique=technique,
            tactic=playbook["tactic"], name=playbook["name"], objective=playbook["objective"],
            queries=queries, success_criteria=playbook["success_criteria"],
            expected_evidence=list(playbook["evidence"]), pitfalls=list(playbook["pitfalls"]),
            required_datasets=list(playbook["datasets"]), effort=playbook["effort"],
        )

    def _generic_plan(self, hypothesis: Hypothesis, technique: str, plan_id: str) -> HuntPlan:
        datasets = hypothesis.datasets or ["auth", "process", "network", "dns", "cloud_audit"]
        queries = [
            HuntQuery(
                query_id=f"{plan_id}-Q{index}", dataset=dataset,
                description=f"Varredura ampla no dataset {dataset} (refinar filtros antes de executar)",
                window_minutes=hypothesis.window_minutes, min_hits=1,
            )
            for index, dataset in enumerate(datasets, start=1)
        ]
        return HuntPlan(
            plan_id=plan_id, hypothesis=hypothesis, technique=technique or "n/d", tactic=hypothesis.tactic or "n/d",
            name="Plano genérico de caça", objective="Plano sem técnica reconhecida; o analista deve refinar os filtros.",
            queries=queries, success_criteria="Definido pelo analista após refinar os filtros.",
            expected_evidence=["Eventos na janela dos datasets selecionados"],
            pitfalls=["Plano genérico tende a gerar falso positivo; não concluir sem revisão humana"],
            required_datasets=datasets, effort="alto",
        )


class HuntRunner:
    def __init__(self, events: Iterable):
        self.events = [as_event_dict(e) for e in events]

    def run(self, plan: HuntPlan, now=None) -> HuntResult:
        now_dt = parse_ts(now) if now is not None else datetime.now(timezone.utc)
        results: list[QueryResult] = []
        notes: list[str] = []

        for query in plan.queries:
            start = now_dt - timedelta(minutes=query.window_minutes)
            matched: list[dict] = []
            dataset_seen = False
            for event in self.events:
                if event.get("dataset") != query.dataset:
                    continue
                dataset_seen = True
                raw_ts = event.get("ts")
                ts = raw_ts if isinstance(raw_ts, datetime) else parse_ts(raw_ts)
                if ts < start or ts > now_dt:
                    continue
                if all(match_filter(event, flt) for flt in query.filters):
                    matched.append(event)

            groups: Counter = Counter()
            if query.group_by:
                for event in matched:
                    groups[str(get_field(event, query.group_by))] += 1

            if query.group_by and query.having_min_count:
                hits = sum(1 for value in groups.values() if value >= query.having_min_count)
            else:
                hits = len(matched)

            if not dataset_seen:
                notes.append(f"Sem eventos no dataset '{query.dataset}' para a consulta {query.query_id}.")
            verdict = "confirmado" if hits >= query.min_hits else ("parcial" if matched else "inconclusivo")
            results.append(QueryResult(
                query.query_id, query.dataset, len(matched), dict(sorted(groups.items())),
                verdict, description=query.description,
            ))

        if any(r.verdict == "confirmado" for r in results):
            overall = "confirmado"
        elif any(r.verdict == "parcial" for r in results):
            overall = "parcial"
        else:
            overall = "inconclusivo"
        return HuntResult(plan.plan_id, overall, results, notes, plan=plan)