# CTI — IOCs offline (Agente Programação 2/3)

Módulo original `src/siem_soar/cti.py`, somente biblioteca padrão, **sem rede**:
nenhum feed é buscado, `load_file` recusa `http(s)://`. Feed remoto futuro entra
por conector próprio, com credencial em cofre e aprovação — nunca daqui.

## Uso

```bash
cd workspace/projetos/siem-soar
PYTHONPATH=src python3 -m siem_soar --regras regras --playbooks playbooks \
  --eventos exemplos/eventos.jsonl \
  --iocs exemplos/iocs.json --iocs exemplos/iocs.csv \
  --iocs exemplos/iocs-stix.json --saida /tmp/saida-cti
python3 -m unittest discover -s tests -v
```

```python
from siem_soar import Engine, IndicatorStore
store = IndicatorStore(min_confidence=50)          # limiar de match
print(store.load_file("exemplos/iocs.json"))       # accepted/merged/rejected
store.add_allowlist("domain", "interno.example.invalid")  # conhecido-bom
engine = Engine.from_paths("regras", "playbooks", cti_store=store)
result = engine.process(event)   # result["cti_matches"] + alerta CTI-001
```

## Formatos de ingestão

| Formato | Entrada | Observações |
|---|---|---|
| JSON/JSONL | lista, `{indicators:[...]}` ou 1 objeto/linha | campos `type,value,confidence,source,tags,valid_from,valid_until,ttl_days,first_seen,last_seen,revoked` (aliases aceitos) |
| CSV | cabeçalho `type,value,...` | delimitador `,`/`;`/tab detectado; tags separadas por `;` |
| STIX-like | bundle `objects[]` | `indicator` com pattern `[ipv4-addr:value = '…']` / `IN ('…','…')`, SCO (`ipv4-addr`, `domain-name`, `url`, `email-addr`), `file.hashes`; objetos de contexto (malware, report…) ignorados |

Tipos: `ipv4`, `ipv6`, `ipv4-cidr`, `ipv6-cidr`, `domain` (incl. curinga
`*.dominio`), `url`, `email`, `md5`, `sha1`, `sha256`, `sha512`. Tipo ausente/
genérico (`ip`, `hash`, `cidr`) é inferido. Valor *defanged* de relatório
(`hxxp://evil[.]example[.]invalid`) é refeito (`refang`) antes de validar.

Item inválido vai para **quarentena** (`IngestResult.rejected` + erros), sem
derrubar a ingestão; `strict=True` levanta na primeira falha. Limites anti-DoS:
entrada ≤ 10 MiB, ≤ 100 mil indicadores/ingestão, valor ≤ 2048 chars.

## Dedupe, confiança, expiração

- **Dedupe** por `(tipo, valor normalizado)`: `EVIL.example.invalid.` e
  `evil.example.invalid` são o mesmo IOC.
- **Confiança** 0–100 (`0.85` = 85). Fontes distintas fundem por OU
  probabilístico `100·(1−∏(1−ci/100))` (50+50 → 75); reingerir a mesma fonte
  é idempotente e não infla o score.
- **Expiração**: `valid_until` explícito, ou TTL padrão por tipo a partir de
  `last_seen` (IP/URL/CIDR 30d, domínio/e-mail 90d, hash 365d). `valid_from`
  futuro e `revoked` também bloqueiam match. `purge_expired()` limpa.
- **Decaimento**: confiança efetiva cai com meia-vida por tipo desde
  `last_seen`; abaixo de `min_confidence` (padrão 50) não casa — IOC velho
  perde força antes de expirar de vez.
- **Allowlist** vence IOC, inclusive pai protegendo subdomínios.

## Match contra eventos

Campos estruturados: `source.ip`/`destination.ip` (+aliases), `dns.question.name`,
`url.domain`, `url.full` (URL exata + host), `file.hash.*`/`process.hash.*`,
`user.email`. Domínio listado casa subdomínio (`domain_suffix`); curinga
`*.dominio` casa qualquer subdomínio; IP casa CIDR listado. Texto livre
(`message`, `process.command_line`, até 8 KiB) é varrido só por URL/IP/hash —
domínio solto em texto não casa (falso positivo demais).

Cada IOC casa **uma vez por evento**; `enrich_event` anota `threat.matches`,
`threat.indicator.{type,value,confidence}`. No `Engine` (opt-in via
`cti_store=`), match vira alerta `CTI-001` (`kind="cti"`, severidade pela
confiança efetiva: ≥90 critical, ≥75 high, ≥50 medium) e pode disparar
playbook por `rule_ids: [CTI-001]` ou tag `cti` — bloqueio continua exigindo
aprovação humana no playbook, como no resto do MVP.

## Segurança / limites honestos

- Validação estrita: IP via `ipaddress` (recusa `0.0.0.0`, multicast, CIDR
  `/0`), domínio IDNA, hash hex de tamanho exato, URL só http/https e **sem
  credencial embutida**. Pattern STIX é extraído por regex fechada — sem
  `eval`, entrada hostil vira item rejeitado.
- Em memória, processo único, sem persistência: `export_json()` /
  `ingest_json()` fazem round-trip para arquivo preservando fontes,
  confiança por fonte e IDs externos (`sources` string = uma fonte;
  NaN/inf em confiança/TTL/data vai para quarentena). Allowlist e limiar
  vão no envelope `export_state()`/`import_state()`. Allowlist vence por
  contenção: domínio liberado protege URL/e-mail/subdomínio, CIDR liberado
  protege os IPs dentro dele. Próximo passo: tabela SQLite + feed assinado
  com verificação de origem.
- CIDR casa por varredura da lista de redes (ok no MVP; indexar se o feed
  crescer para dezenas de milhares de redes).
- Sem coleta remota TAXII nem enriquecimento externo (WHOIS/reputação):
  deliberado — rede só com conector aprovado e auditável. O parse offline
  de envelope TAXII 2.1/STIX já existe em `ori_cti_connectors`
  (`TaxiiConnector`, mock, sem chave), junto de MISP/OpenCTI/abuse.ch.
