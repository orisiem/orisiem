"""Modelo canonico de campos do ORI SIEM."""
import difflib
from dataclasses import dataclass

STRING = "string"
INT = "int"
FLOAT = "float"
DATETIME = "datetime"
BOOL = "bool"
IP = "ip"
DICT = "dict"
NUMERIC = (INT, FLOAT)


@dataclass(frozen=True)
class Field:
    name: str
    type: str
    label: str
    searchable: bool = False
    sortable: bool = False
    aggregatable: bool = True
    aliases: tuple = ()


FIELDS = (
    Field("tenant_id", STRING, "Tenant", aggregatable=False),
    Field("event_id", STRING, "ID do evento", sortable=True, aggregatable=False),
    Field("timestamp", DATETIME, "Data/hora (UTC)", sortable=True, aggregatable=False),
    Field("ingest_time", DATETIME, "Coleta (UTC)", sortable=True, aggregatable=False),
    Field("source", STRING, "Fonte", searchable=True, sortable=True),
    Field("product", STRING, "Produto", searchable=True, sortable=True),
    Field("category", STRING, "Categoria", searchable=True, sortable=True),
    Field("host", STRING, "Host", searchable=True, sortable=True, aliases=("hostname", "host_name")),
    Field("src_ip", IP, "IP origem", searchable=True, sortable=True, aliases=("source_ip",)),
    Field("dst_ip", IP, "IP destino", searchable=True, sortable=True, aliases=("destination_ip",)),
    Field("src_port", INT, "Porta origem", sortable=True),
    Field("dst_port", INT, "Porta destino", sortable=True),
    Field("user", STRING, "Usuario", searchable=True, sortable=True, aliases=("username", "usuario")),
    Field("action", STRING, "Acao", searchable=True, sortable=True),
    Field("outcome", STRING, "Resultado", searchable=True, sortable=True),
    Field("severity", STRING, "Severidade", searchable=True, sortable=True),
    Field("mitre_technique", STRING, "Tecnica MITRE", searchable=True, sortable=True,
          aliases=("technique", "mitre")),
    Field("rule_name", STRING, "Regra", searchable=True, sortable=True, aliases=("rule",)),
    Field("duration_ms", FLOAT, "Duracao (ms)", sortable=True),
    Field("bytes_out", INT, "Bytes enviados", sortable=True),
    Field("message", STRING, "Mensagem", searchable=True, aggregatable=False,
          aliases=("msg", "mensagem")),
    Field("attributes", DICT, "Atributos", aggregatable=False),
)

FIELDS_BY_NAME = {f.name: f for f in FIELDS}
ALIASES = {a: f.name for f in FIELDS for a in f.aliases}
SEARCHABLE_FIELDS = tuple(f.name for f in FIELDS if f.searchable)
SORTABLE_FIELDS = tuple(f.name for f in FIELDS if f.sortable)
AGGREGATABLE_FIELDS = tuple(f.name for f in FIELDS if f.aggregatable)
DEFAULT_COLUMNS = ("timestamp", "severity", "host", "user", "action", "outcome", "source",
                   "rule_name", "message")
HIDDEN_FIELDS = ("tenant_id", "_text")


def resolve_field(name):
    key = str(name or "").strip().lower()
    if key in FIELDS_BY_NAME:
        return key
    return ALIASES.get(key, key)


def get_field(name):
    return FIELDS_BY_NAME.get(resolve_field(name))


def suggest_fields(name, limit=3):
    pool = list(FIELDS_BY_NAME) + list(ALIASES)
    return difflib.get_close_matches(str(name or "").strip().lower(), pool, n=limit, cutoff=0.6)


def suggest_field(name, limit=3):
    hits = suggest_fields(name, limit)
    return hits[0] if hits else ""