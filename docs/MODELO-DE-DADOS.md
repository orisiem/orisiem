# Modelo de dados

## `Event`

Evento normalizado: campos pontuados, instante, origem e tenant. Imutável
(`frozen`, `slots`).

| Campo | Tipo | Descrição |
|---|---|---|
| `fields` | `Mapping[str, Any]` | Campos canônicos em chave pontuada |
| `timestamp` | `datetime` | Instante do evento em UTC |
| `source` | `str` | Formato/origem detectado (`json`, `syslog`, `cef`, `kv`, `text`) |
| `id` | `str` | Identificador curto gerado |
| `tenant_id` | `str` | Sempre preenchido pelo chamador a partir da credencial |
| `raw_ref` | `str` | Hash curto do registro bruto |

Métodos: `get(nome, default)`, `fingerprint()`, `with_fields(fields)`.

## Campos canônicos

| Campo | Alias aceitos |
|---|---|
| `source.ip` | `src_ip`, `src`, `source_ip`, `client_ip`, `remote_ip` |
| `destination.ip` | `dst_ip`, `dest`, `dest_ip`, `destination_ip` |
| `source.port` | `src_port`, `spt` |
| `destination.port` | `dst_port`, `dest_port`, `dpt` |
| `user.name` | `user`, `username`, `account`, `userid` |
| `host.name` | `hostname`, `host`, `computer` |
| `process.name` | `process`, `image`, `exe` |
| `process.command_line` | `command_line`, `cmdline`, `command` |
| `event.action` | `action`, `activity`, `event_type` |
| `event.outcome` | `outcome`, `result`, `status` → normalizado para `success`/`failure` |
| `event.code` | `event_id`, `eventid` |
| `message` | `msg`, `log`, `description` |
| `network.transport` | `proto`, `protocol` |
| `url.full` | `url`, `uri`, `request_url` |
| `file.hash.sha256` | `sha256`, `hash_sha256` |

## `Alert`

| Campo | Descrição |
|---|---|
| `rule_id`, `title`, `severity` | Origem e classificação |
| `event_ids` | Tupla de ids dos eventos que compõem o alerta |
| `tenant_id` | Tenant do alerta |
| `group` | Chave de agrupamento da correlação (`group_by`) |
| `tags` | Técnicas ATT&CK e tags livres |
| `context` | Resumo do contexto (usuário, IP, host, contagem) |
| `kind` | `detection`, `correlation`, `cti` ou `vuln` |
| `score`, `band` | Score 0–100 e faixa textual |
| `dedup_key` | Chave de deduplicação |

`to_dict()` serializa o alerta para JSON.

## `Case`

Caso investigativo com SLA. Em `store.py` a tabela `cases` guarda
`id`, `tenant_id`, `title`, `severity`, `status`, `assignee`, `alert_ids`,
`notes`, `created_at`, `updated_at`, `sla_due_at`.

### SLA por severidade

| Severidade | Prazo |
|---|---|
| `critical` | 1 h |
| `high` | 4 h |
| `medium` | 24 h |
| `low` / `info` | 120 h |

## Deduplicação

`dedup_key(tenant_id, rule_id, entity, when, bucket_seconds=3600)` — a chave é
SHA-256 de `tenant|regra|entidade|bucket`. A entidade é o grupo do alerta
(quando há correlação) ou `user.name` → `host.name` → `source.ip` → `unknown`.

## Retenção (padrão atual)

| Item | Onde | Limite |
|---|---|---|
| Eventos | memória (`deque`) | `max_events=5000` |
| Alertas | memória (`deque`) | `max_alerts=5000` |
| Dedup | memória | 50 000 chaves |
| Casos e auditoria | SQLite | sem limite |

Para retenção maior, trocar o `Store` por adaptador externo mantendo a interface
(`add_event`, `events`, `add_alert`, `alerts`, `create_case`, `get_case`,
`list_cases`, `update_case`, `audit`, `verify_audit`).

## Trilha de auditoria

Cada linha guarda `prev_hash` e `hash = sha256(ts, tenant, actor, action, object,
result, prev_hash)`. `verify_audit()` recalcula a cadeia e devolve `False` na
primeira linha alterada.
