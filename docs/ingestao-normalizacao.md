# Ingestão universal e normalização automática

O ORI SIEM aceita **todos os tipos de log** com detecção automática por
registro — formatos podem vir **misturados no mesmo arquivo/fluxo**.
Código original em `src/siem_soar/ingest.py` (só stdlib, sem rede).

## Formatos aceitos

| Formato | Detecção | Observações |
|---|---|---|
| JSON / JSONL | objeto/lista válido | array e wrappers (`Records`, `records`, `value`, `entries`, `events`, `logs`, `items`) desembrulhados |
| Syslog RFC 5424 | `<PRI>1 ts host app pid msgid [SD] msg` | structured data, facility/severidade do PRI |
| Syslog RFC 3164 / ISO | `Mmm dd hh:mm:ss host app[pid]:` ou ISO | extração SSH (logon sucesso/falha), kv embutido |
| CEF | `CEF:` (puro ou sobre syslog) | extensão `chave=valor` com espaços, severidade 0–10; timestamp do prefixo syslog aproveitado |
| LEEF | `LEEF:` | extensão por tab, `\|` ou delimitador customizado declarado (`^\|src=...^usrName=...`) |
| CSV / TSV | cabeçalho reconhecido | delimitador `,`, `;` ou tab; sem cabeçalho vira `col1..colN` |
| XML | documento XML | genérico achatado; DOCTYPE/ENTITY recusado (XXE) |
| Windows Event XML/JSON | `<Event>` / `EventID+Channel` | EventID 4624/4625/4688/7045/1102…, hashes Sysmon |
| key=value | ≥2 pares | valores com aspas |
| Apache/Nginx | access combined/common, Apache error e Nginx error (`2026/12/25 21:00:00 [error] ...`) | método, status, bytes, referrer, user-agent, `url.path` |
| AWS CloudTrail | `eventSource+eventName` | identidade, região, conta, erro |
| Azure | `timeGenerated`/`operationName+resourceId` | caller IP, resultado, nível |
| GCP | `insertId`/`logName`+payload | protoPayload/jsonPayload, severidade |
| Firewall / proxy / DNS / e-mail / EDR / OT | pelo conteúdo (`ori.domain`) | deny/allow, URL/UA, query/qtype, SPF/DKIM/DMARC, processo/hash, Modbus/DNP3/S7/IEC104 |
| Texto livre | fallback | extrai IP, URL, e-mail, hash, timestamp |

## Normalização automática

- **Campos canônicos** pontilhados estilo ECS: `source.ip`,
  `destination.port`, `user.name/domain/email`, `host.name`,
  `process.name/pid/command_line/parent.*`, `file.hash.sha256/sha1/md5`,
  `url.full/domain`, `dns.question.name`, `http.*`, `network.*`,
  `email.*`, `cloud.provider/account.id/region/service.name`,
  `event.action/outcome/category/severity/code`, `rule.name`,
  `threat.technique.id`, `related.ip/user/host`.
- **Projeção OCSF-like**: `ocsf.class_uid/class_name/category_uid/
  severity_id/time` (Authentication, Network/HTTP/DNS/Email Activity,
  Process/File Activity, Detection/Vulnerability Finding).
- **Timestamps/timezones**: ISO 8601, epoch s/ms/µs/ns, compacto
  `YYYYMMDDHHMMSS`, RFC 3164 sem ano (com virada de ano), RFC 2822
  (e-mail), Apache, `dd/mm/aaaa`, abreviações (BRT/EST…), sufixo IANA
  (`... America/Sao_Paulo`) e `date=`+`time=` separados (Fortinet);
  sem fuso assume o `--timezone` configurado (com DST via ZoneInfo) e
  marca `ori.timestamp_assumed_timezone`. Timestamp presente mas
  inválido marca `ori.timestamp_invalid`/`ori.timestamp_missing` e
  penaliza a qualidade. Tudo convertido para UTC. BOM (UTF-8) no
  início de arquivo/registro é tolerado em todos os formatos.
- **Severidade** unificada (`informational|low|medium|high|critical`)
  a partir de syslog PRI (escala invertida 0–7), CEF 0–10, Windows
  Level (1=Critical..5=Verbose), Suricata `alert.severity` (invertida),
  JSON genérico crescente (estilo OCSF severity_id), palavras e outcome.
  Cada escala é interpretada pelo formato — `severity: 0` em JSON é
  informational, não emergência.
- **MITRE ATT&CK** inferido por heurística original (brute force
  T1110, PowerShell T1059.001, LSASS T1003, ransomware T1486, OT
  T0855…) sem sobrescrever técnica já presente no log.
- **Validação**: IP, porta (0–65535), status HTTP (100–599), hash e
  técnica MITRE (`T####[.###]`) inválidos não quebram nem somem — vão
  para `ori.invalid.*` e entram em `ori.invalid_fields`. Menção negada
  ("nenhum ransomware encontrado") não infere MITRE nem severidade.
- **Qualidade/confiança**: `ori.confidence` (parser) e `ori.quality`
  (0–1: formato + timestamp + entidades + ação + mensagem − inválidos).
- **Quarentena**: JSON/XML inválido, registro vazio (`{}`), binário
  (NUL), registro > 1 MB e XML com DOCTYPE/ENTITY vão para quarentena
  com motivo (`stats.quarantine_by_format`); o pipeline nunca cai por
  causa de um registro. Wrapper vazio (`{"Records":[]}`) e CSV só com
  cabeçalho geram zero registros, não eventos-fantasma; linhas CSV
  ragged preservam colunas extras e linhas de outro formato misturadas
  a um CSV são registros próprios. Prosa com vírgulas não é CSV e
  syslog comum não é classificado como EDR.
- **Deduplicação** (opt-in, `parse_many(..., dedupe=True)` ou
  `UniversalConnector(dedupe=True)`): remove duplicatas exatas (mesmo
  instante + mesmo conteúdo, via `event_dedup_key`/`fingerprint`
  estável sem campos voláteis de ingestão) e conta em
  `stats.duplicates_removed`. Desligada por padrão: repetições em
  instantes diferentes contam para correlação.
- **Schema evolution**: `SchemaRegistry` registra campos/tipos novos
  e conflitos de tipo (ambos versionam e mudam o
  `ori.schema.fingerprint`, que inclui os tipos). Campo desconhecido
  é **preservado** no evento.
- `log.original` guarda o registro bruto (truncado em 4 KB).

## Uso

```bash
# qualquer arquivo, qualquer formato (misturado inclusive)
PYTHONPATH=src python3 -m siem_soar --eventos exemplos/formatos/logs-mistos.log
PYTHONPATH=src python3 -m siem_soar --eventos exemplos/formatos/eventos.csv \
    --timezone America/Sao_Paulo --mostrar-eventos
```

```python
from siem_soar.ingest import UniversalConnector, parse_any, parse_many

batch = parse_many("logs-mistos.log")      # eventos + quarentena + stats
result = parse_any("CEF:0|...")            # 1 registro, formato detectado
connector = UniversalConnector(default_timezone="America/Sao_Paulo")
for event in connector.read("qualquer.log"):
    ...                                     # event.fields canônicos
print(connector.last_batch.stats)           # by_format, avg_quality, schema
print(connector.quarantined)                # registros recusados + motivo
```

Fixtures sintéticas em `exemplos/formatos/` (`logs-mistos.log`,
`logs-extras.log`, CSV `,`/`;`/TSV, `email.eml`, `windows-sysmon.json`,
CloudTrail); testes em `tests/test_ingest_universal.py` (matriz de
formatos, timestamps, dedup, qualidade, schema e quarentena).
