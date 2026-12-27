# ori_cti_connectors — conectores CTI (mock, sem chave)

Conectores originais do ORI SIEM para feeds de inteligência de ameaças:
**MISP, OpenCTI, STIX/TAXII, AlienVault OTX, AbuseIPDB, URLhaus
(abuse.ch), MalwareBazaar (abuse.ch) e ThreatFox (abuse.ch)**. Somente biblioteca padrão, código original, licença proposta
Apache-2.0 (mesma do projeto).

## Estágio atual: parser + mock, zero rede

Cada conector sabe **interpretar** a forma pública de resposta do provedor e
normalizar para um IOC canônico. **Nada aqui abre rede, lê variável de
ambiente ou guarda credencial.** Sem transporte injetado, `fetch()` usa o
`MockTransport` com fixtures inventadas:

- IPs só das faixas de documentação RFC 5737 / RFC 3849;
- domínios e URLs só em `.invalid` (RFC 2606, nunca resolve);
- hashes da string vazia / sintéticos — não identificam malware nenhum.

A configuração guarda só o **nome** da variável de ambiente onde a chave
viverá no cofre (`MISP_API_KEY`, `OPENCTI_API_KEY`, `OTX_API_KEY`,
`ABUSEIPDB_API_KEY`, `ABUSE_CH_AUTH_KEY`, `TAXII_API_KEY`); passar o valor da chave como
`api_key_env` é recusado. Transporte HTTP real, quando existir, entra
injetado pelo chamador, fora deste pacote — assim teste/demo nunca gastam
cota nem vazam chave, e feed externo nunca é chamado por acidente.

## Uso

```python
import sys; sys.path.insert(0, "src")
from ori_cti_connectors import fetch_all_mock, parse_payload, get_connector

result = fetch_all_mock()                 # 8 provedores, fixtures, dedupe
for ioc in result.active(min_confidence=60):
    print(ioc.type, ioc.value, ioc.confidence, ioc.sources, ioc.expires_at)

result = parse_payload("misp", payload)   # payload já obtido (arquivo etc.)
result = get_connector("threatfox").fetch_mock()
print(result.accepted, result.rejected, result.skipped, result.errors)
```

Integração com o núcleo (preserva confiança por fonte na fusão do store):

```python
from siem_soar import IndicatorStore
from ori_cti_connectors import fetch_all_mock, ingest_into_store
store = IndicatorStore()
ingest_into_store(fetch_all_mock(), store)
```

## Normalização, dedupe, confiança, TTL

- **Normalização antes do dedupe**: defang desfeito (`hxxp://a[.]b`),
  domínio em minúsculas/IDNA sem ponto final, URL sem fragmento nem porta
  padrão (credencial embutida é recusada), CIDR na forma de rede, hash em
  minúsculas, tipo genérico (`ip`, `hash`) inferido do valor.
- **Dedupe** por `(tipo, valor normalizado)`, dentro do provedor e entre
  provedores na agregação.
- **Confiança 0–100 por fonte**, fundida por OU probabilístico
  `100·(1−∏(1−ci/100))` (duas fontes a 50 → 75). Reingerir a mesma fonte é
  idempotente (fica o maior valor dela), então re-sync não infla score.
- **TTL sempre presente**: expiração explícita do provedor vence; senão TTL
  do conector (quando mais curto) ou padrão do tipo — IP/URL 30d, domínio/
  e-mail 90d, hash 365d — contado de `last_seen`. Confiança **efetiva**
  decai com meia-vida igual ao TTL do tipo; expirado/revogado/ainda-não-
  válido não entra em `active()`.
- **Proveniência no round-trip**: `to_record()`/`to_dict()` emitem
  `sources` + `confidence_by_source` + `external_ids`; reimportar no núcleo
  preserva fontes e confiança por fonte (sem feed fictício `a+b`).
  `sources` como string é uma fonte só, nunca caractere a caractere;
  confiança NaN/inf/bool vai para quarentena, nunca vira score máximo.
- **Quarentena**: item inválido conta `rejected` com erro registrado; item
  válido fora de escopo conta `skipped`. Só payload irreconhecível levanta
  `ConnectorError`. Tetos anti-DoS em itens/valor/tags/erros.

## Mapeamento por provedor

| provedor | forma aceita | confiança | TTL | fora de escopo (`skipped`) |
|---|---|---|---|---|
| MISP | `response.Attribute`, `Event.Attribute`, lista | `to_ids` 85, senão 60 | padrão do tipo | comentário, CVE, YARA, tipo sem IOC; composto `ip-dst\|port`/`filename\|md5` extrai a parte IOC |
| STIX/TAXII | envelope TAXII 2.1 `{id, more, next, objects[]}` ou bundle STIX | `confidence` do indicador (padrão neutro 50) | `valid_until` ou padrão | objeto de contexto (malware, relationship…); paginação é do transporte injetado |
| OpenCTI | GraphQL `data.indicators.edges[].node`, bundle STIX (indicator + SCO) | `confidence` do indicador (padrão 70) | `valid_until` ou padrão | objeto de contexto (malware etc.); pattern só via regex fechada, sem eval |
| OTX | `results[].indicators[]` (pulses) | 70 fixa (sem score por IOC) | padrão do tipo | CVE/YARA/mutex, indicador inativo |
| AbuseIPDB | `data` objeto (`check`) ou lista (`blacklist`) | `abuseConfidenceScore` direto | 7 dias | allowlist (`isWhitelisted`), score < `min_score` (padrão 25); `domain` é só contexto |
| URLhaus | `urls[]`, consulta de URL única | online 90, offline 55, outro 70 | 14d / 7d / 14d | `query_status: no_results` = vazio válido |
| MalwareBazaar | `data[]` amostras | 95 com assinatura, 85 sem | padrão (hash 365d) | emite 1 IOC por hash presente (sha256/sha1/md5) |
| ThreatFox | `data[]` IOCs | `confidence_level` direto (padrão 70) | padrão do tipo | `ip:port` perde a porta (vai p/ contexto, faixa validada) |

## Arquivos

- `models.py` — IOC canônico, normalização, dedupe/confiança/TTL/decaimento.
- `connectors_cti.py` — os 8 conectores, transporte mock/injetável, registro,
  agregação e ponte para o `IndicatorStore` do núcleo.
- `fixtures.py` — payloads inventados por provedor (datas relativas a `now`,
  duplicatas entre provedores plantadas de propósito).
- `tests/test_cti_connectors.py` + `tests/test_qa_cti_feeds_vuln_quality.py`
  — testes (relógio fixo, zero rede), incl. TAXII, NaN e round-trip.

## Testes

```bash
python3 -m unittest tests.test_cti_connectors -v   # da raiz do projeto
python3 -m unittest discover -s tests -v           # suíte inteira
```
