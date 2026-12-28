# Configuração — ORI EXPORT 1.0.0

## Variáveis de ambiente
| Variável | Padrão | Descrição |
|---|---|---|
| `ORI_EXPORT_ASYNC_THRESHOLD` | `5000` | Linhas acima das quais a exportação vira job assíncrono |
| `ORI_EXPORT_MAX_ROWS` | `250000` | Teto duro de linhas; acima disso a exportação é recusada |
| `ORI_EXPORT_MAX_SYNC_BYTES` | `8388608` | Teto de bytes da resposta síncrona (acima → job já concluído) |
| `ORI_EXPORT_JOB_TTL` | `3600` | Validade (s) do artefato de um job |
| `ORI_EXPORT_CHART_POINTS` | `40` | Máximo de barras em gráfico SVG/PNG |
| `ORI_EXPORT_PNG_ROWS` | `120` | Máximo de linhas em imagem de tabela |
| `ORI_EXPORT_MASKING` | `standard` | `standard` ou `strict` |
| `ORI_EXPORT_UNMASK_ROLE` | `lead` | Papel mínimo para exportar sem mascaramento |

## Papéis (`role_levels`)
`viewer` 10 · `analyst` 20 · `responder` 30 · `auditor` 40 · `lead` 40 · `admin` 50

## Papel mínimo por contexto
| Contexto | Papel mínimo |
|---|---|
| `search` | analyst |
| `dashboard` | viewer |
| `widget` | viewer |
| `alerts` | viewer |
| `cases` | viewer |
| `audit` | auditor |
| `assets` | viewer |
| `report` | analyst |

## Sobrescrita em código
```python
from ori_export import ExportPolicy, ExportService
policy = ExportPolicy(async_threshold_rows=2000, max_export_rows=100000,
                      masking_level="strict", job_ttl_seconds=900)
service = ExportService(policy=policy)