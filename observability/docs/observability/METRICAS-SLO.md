# Métricas, SLIs e SLOs

## Catálogo de métricas

| Métrica | Tipo | Labels | Descrição |
|---|---|---|---|
| `ori_pipeline_stage_events_total` | counter | stage, source, result | Eventos por etapa e resultado |
| `ori_pipeline_stage_errors_total` | counter | stage, source | Erros por etapa |
| `ori_pipeline_stage_duration_ms` | histogram | stage, source | Duração por etapa (ms) |
| `ori_event_pipeline_duration_ms` | histogram | source | Duração total do evento (ms) |
| `ori_event_pipeline_completed_total` | counter | source, status | Eventos concluídos por status |
| `ori_events_ingested_total` | counter | source | Eventos ingeridos por fonte |
| `ori_events_dropped_total` | counter | source, reason | Eventos descartados |
| `ori_events_quarantined_total` | counter | source, reason | Eventos em quarentena |
| `ori_source_last_event_timestamp_seconds` | gauge | source | Epoch do último evento |
| `ori_source_events_per_second` | gauge | source | EPS atual |
| `ori_pipeline_queue_depth` | gauge | queue | Profundidade da fila |
| `ori_pipeline_queue_capacity` | gauge | queue | Capacidade da fila |
| `ori_connector_up` | gauge | source | 1 up / 0.5 degradado / 0 down |
| `ori_platform_health` | gauge | component, kind | Estado por componente |
| `ori_platform_health_checks_total` | counter | result | Verificações de saúde |
| `ori_host_cpu_percent` / `_memory_percent` / `_disk_percent` | gauge | — | Recursos do host |
| `ori_metrics_series_dropped_total` | counter | metric | Séries descartadas (cardinalidade) |

## SLOs padrão

| SLO | SLI | Meta | Janela | Limiar |
|---|---|---|---|---|
| `ori_availability` | checks de saúde com `result="up"` | 99,5% | 30 d | — |
| `ori_ingest_latency` | duração da etapa `ingest` ≤ 5 s | 95% | 24 h | 5000 ms |
| `ori_normalize_success` | etapa `normalize` com `result="ok"` | 99% | 24 h | — |
| `ori_correlate_latency` | duração da etapa `correlate` ≤ 10 s | 95% | 24 h | 10000 ms |
| `ori_mttr` | alertas encerrados em ≤ 30 min | 90% | 7 d | 1800 s |

Orçamento de erro: `budget = 1 - meta`; `consumido = (1 - obtido) / budget`.
Status: `ok` (< 75%), `warning` (≥ 75%), `breach` (≥ 100%), `no_data` (sem amostras).

## Regras de alerta de observabilidade

| ID | Tipo | Severidade | Limite | Significado |
|---|---|---|---|---|
| OBS-001 | source_stalled | warning | 120 s | Fonte declarada sem eventos |
| OBS-002 | queue_growing | warning | 100/min ou depth 5000 | Fila crescendo |
| OBS-003 | discard_rate | critical | 2% | Descarte acima do limite |
| OBS-004 | stage_error_rate | critical | 5% | Erro por etapa |
| OBS-005 | resource_threshold | warning | 90% | Recurso do host crítico |
| OBS-006 | slo_breach | critical | 100% do orçamento | SLO em breach |

Cada alerta tem `dedupe_key`, cooldown configurável (`ORI_OBS_ALERT_COOLDOWN_SECONDS`)
e é resolvido automaticamente quando a condição cessa.

## Exemplos de consulta (PromQL, conceito público)

```promql
sum by (source) (rate(ori_events_ingested_total[5m]))          # EPS por fonte
histogram_quantile(0.95, sum by (le, stage) (rate(ori_pipeline_stage_duration_ms_bucket[5m])))
sum(rate(ori_events_dropped_total[5m])) / sum(rate(ori_events_ingested_total[5m]))