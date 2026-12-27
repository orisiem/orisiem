# Referência API e CLI

Todas as interfaces atuais são locais/offline. Não há servidor HTTP de
produção, autenticação ou transporte real de feeds nesta versão. Para a lista
gerada de símbolos públicos, ver [referencia-codigo.md](referencia-codigo.md).

## API Python principal

```python
from siem_soar import Engine, IndicatorStore, UniversalConnector

connector = UniversalConnector(timezone="America/Sao_Paulo")
batch = connector.read("exemplos/formatos/logs-mistos.log")
print(batch.summary())          # formatos, qualidade, quarentena, schema
print(batch.events[0].to_dict())
```

`Engine.from_paths(...)` carrega regras/playbooks/IOCs locais e
`process_many(eventos)` devolve alertas/execuções conforme a configuração.
Ações destrutivas nascem em dry-run e exigem aprovação explícita.

## API CTI e vulnerabilidades

```python
from ori_cti_connectors import fetch_all_mock, parse_payload
from ori_vuln_feeds import load_demo_store, rank_records

cti = fetch_all_mock()                 # fixtures, zero rede/chave
store = load_demo_store()              # fixtures, zero rede/chave
ranked = rank_records(store.all())
```

`parse_payload(provedor, payload)` aceita payload já obtido pelo chamador.
Chaves, termos de uso, rate limit e transporte real ficam fora dos pacotes e
devem ser injetados somente após aprovação e cofre de segredos.

## API de alerta/score

```python
from ori_api_cli import OriApi
from ori_api_cli.fixtures import alerta_sintetico, iocs_csv_sinteticos

api = OriApi()
api.importar_texto(iocs_csv_sinteticos(), formato="csv")
alerta = api.enriquecer_alerta(alerta_sintetico())
print(alerta["ori"]["score"])
print(api.listar_feeds())
```

Erros de uso da fachada são sinalizados como `ApiError` (inclusive epoch
fora do intervalo e entrada que não é texto); registros inválidos
de feed/IOC são contados/rejeitados sem derrubar o lote, salvo modo estrito.
Importação JSON/JSONL aceita BOM UTF-8, rotula `.jsonl` como `jsonl` e
expande registro multi-fonte (`confidence_by_source`/`sources` da
exportação, `source="a+b"` dos conectores CTI) em um registro por fonte,
preservando a confiança por fonte no roundtrip exportar → reimportar.
No score, `sources` como string é um feed só e confiança NaN/inf vale 0.
Registro de vulnerabilidade cru (`VulnerabilityRecord.to_dict()`) sem
`severity` pontua por `cvss_severity`/`cvss_score`, com KEV/EPSS alto como
contexto — nunca cai na base neutra só por faltar o campo do alerta.

## CLI principal

```bash
PYTHONPATH=src python3 -m siem_soar \
  --eventos exemplos/formatos/logs-mistos.log \
  --timezone America/Sao_Paulo \
  --mostrar-eventos
```

| Opção | Significado |
|---|---|
| `--eventos ARQUIVO` | obrigatório; qualquer formato suportado |
| `--formato auto\|jsonl\|syslog` | `auto` detecta por registro, inclusive misturado |
| `--timezone TZ` | fuso assumido quando o timestamp não traz fuso |
| `--regras`, `--playbooks` | diretórios/arquivos YAML locais |
| `--iocs ARQUIVO` | IOC local; pode repetir para vários feeds |
| `--cti-min-confianca N` | confiança efetiva mínima do match (0–100) |
| `--mostrar-eventos` | inclui eventos normalizados na saída |
| `--aprovar passo[,playbook/passo/alerta]` | aprovações SOAR de uso único (exige `--aprovador`) |
| `--aprovador nome` | quem aprova; vai para a auditoria |
| `--executar` | desliga dry-run; usar só com aprovação e ambiente seguro |
| `--saida ARQUIVO` | grava a saída JSON em arquivo local |

## CLI de IOC/alerta/score

```bash
PYTHONPATH=src python3 -m ori_api_cli importar-ioc exemplos/iocs.csv --detalhar
PYTHONPATH=src python3 -m ori_api_cli listar-feeds --ioc exemplos/iocs.json
PYTHONPATH=src python3 -m ori_api_cli enriquecer-alerta alerta.json --ioc exemplos/iocs.json
PYTHONPATH=src python3 -m ori_api_cli calcular-score alerta.json --formato texto
```

Subcomandos: `importar-ioc` (aliases `importar`, `import`),
`enriquecer-alerta` (`enriquecer`, `enrich`), `calcular-score` (`score`) e
`listar-feeds` (`feeds`). Opções comuns: `--min-confianca`, `--agora` para
relógio determinístico, `--formato json|texto` e `--saida`. `-` lê stdin onde
documentado no `--help`. `--estrito` na importação retorna código 3 se houver
rejeitados.

## Contratos e estabilidade

- Versões atuais: núcleo `0.5.0` (fonte única: `siem_soar.__version__`); pacotes CTI/vuln `0.1.0`.
- Campos canônicos seguem estilo ECS com projeção OCSF-like; campos originais
  desconhecidos são preservados e registrados no schema.
- Saídas JSON devem ser tratadas como contrato em evolução até a primeira
  release estável; mudanças incompatíveis exigem changelog e testes.
- Nunca passe segredo, CPF, token ou dado real em argumento, fixture ou issue.
