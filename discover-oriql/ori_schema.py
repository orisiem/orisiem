
"""ORI SIEM — modelo canonico de campos (ori_schema.py).

Define os campos canonicos usados por DISCOVER, ORIQL e ANALISES.
Todos os conectores normalizam para estes nomes (equivalente ao UDM do
Chronicle): buscar, agregar e criar regras usam sempre o mesmo vocabulario.
"""
from __future__ import annotations

from dataclasses import asdict, dataclass


@dataclass(frozen=True)
class FieldSpec:
    name: str
    type: str
    label: str
    description: str = ""
    group: str = "geral"


CANONICAL_FIELDS: tuple[FieldSpec, ...] = (
    FieldSpec("@timestamp", "timestamp", "Data/hora (UTC)", "Instante do evento, sempre em UTC", "tempo"),
    FieldSpec("tenant_id", "string", "Tenant", "Isolamento obrigatorio entre clientes", "tempo"),
    FieldSpec("event_id", "string", "ID do evento", "Identificador unico do evento", "geral"),
    FieldSpec("event_type", "string", "Tipo de evento", "auth, http, network, process...", "geral"),
    FieldSpec("severity", "string", "Severidade", "info, low, medium, high, critical", "geral"),
    FieldSpec("action", "string", "Acao", "login, logout, allow, deny, exec...", "geral"),
    FieldSpec("outcome", "string", "Resultado", "success | failure", "geral"),
    FieldSpec("user", "string", "Usuario", "Usuario normalizado", "identidade"),
    FieldSpec("user_domain", "string", "Dominio", "Dominio do usuario", "identidade"),
    FieldSpec("host", "string", "Host", "Hostname", "host"),
    FieldSpec("src_ip", "ip", "IP origem", "Endereco de origem", "rede"),
    FieldSpec("src_port", "int", "Porta origem", "Porta de origem", "rede"),
    FieldSpec("dst_ip", "ip", "IP destino", "Endereco de destino", "rede"),
    FieldSpec("dst_port", "int", "Porta destino", "Porta de destino", "rede"),
    FieldSpec("protocol", "string", "Protocolo", "tcp, udp, icmp...", "rede"),
    FieldSpec("http_method", "string", "Metodo HTTP", "GET, POST...", "web"),
    FieldSpec("http_status", "int", "Status HTTP", "Codigo de resposta", "web"),
    FieldSpec("url", "string", "URL", "Caminho ou URL requisitada", "web"),
    FieldSpec("domain", "string", "Dominio destino", "Dominio consultado", "web"),
    FieldSpec("process_name", "string", "Processo", "Nome do processo", "host"),
    FieldSpec("process_cmdline", "string", "Linha de comando", "Command line completo", "host"),
    FieldSpec("parent_process", "string", "Processo pai", "Processo pai", "host"),
    FieldSpec("file_path", "string", "Arquivo", "Caminho do arquivo", "host"),
    FieldSpec("file_hash", "string", "Hash", "Hash do arquivo", "host"),
    FieldSpec("bytes", "int", "Bytes transferidos", "Volume de dados", "rede"),
    FieldSpec("rule_id", "string", "Regra", "Regra de deteccao", "deteccao"),
    FieldSpec("mitre_technique", "string", "Tecnica MITRE", "Ex.: T1078", "deteccao"),
    FieldSpec("sensor", "string", "Sensor", "Coletor de origem", "geral"),
    FieldSpec("message", "string", "Mensagem", "Resumo textual do evento", "geral"),
    FieldSpec("raw", "string", "Evento bruto", "Payload original", "geral"),
)

FIELD_MAP = {f.name: f for f in CANONICAL_FIELDS}
FIELD_NAMES = frozenset(FIELD_MAP)
DEFAULT_DISCOVER_COLUMNS = [
    "@timestamp", "severity", "event_type", "user", "src_ip", "host", "action", "message",
]


def field_type(name: str) -> str:
    spec = FIELD_MAP.get(name)
    return spec.type if spec else "string"


def schema_as_list() -> list:
    return [asdict(f) for f in CANONICAL_FIELDS]
