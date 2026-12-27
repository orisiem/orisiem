# ORI SIEM — Observabilidade

**Versão:** 1.0.0 · **Data:** 2026-12-27 · **Status:** estável
**Módulo:** `ori_observability` · **Console:** tela 17 (Observabilidade)

## O que é

Camada de observabilidade do próprio ORI SIEM: saúde do pipeline, EPS por fonte,
latência por etapa, filas, descartes/quarentena, recursos do host, SLO/SLI com
orçamento de erro, MTTR, traces de ponta a ponta e alertas sobre a plataforma.
Tudo em Python stdlib, sem dependências externas, com dados sintéticos.

## Requisitos

- Python 3.10+
- Nenhuma biblioteca de terceiros

## Instalação

Copiar `ori_observability/` para a raiz do repositório do ORI SIEM e
`console/observability.*` para o diretório do console.

## Uso rápido

```python
from ori_observability import ObservabilityHub, OriAlertBridge

alertas_ori = []
hub = ObservabilityHub()
hub.alerts.add_sink(OriAlertBridge(alertas_ori.append))  # publica no alerta do ORI
hub.declare_source("wazuh")

evento = hub.start_event("wazuh", event_id="evt-0001")
with hub.stage(evento, "collect"):
    ...            # coleta
with hub.stage(evento, "ingest"):
    ...            # ingestão
with hub.stage(evento, "normalize"):
    ...            # normalização para o modelo canônico
with hub.stage(evento, "correlate"):
    ...            # correlação de regras
hub.finish_event(evento, "ok")

hub.record_queue("ingest", depth=120, capacity=1000)
hub.record_drop("wazuh", "fila_cheia", 2)
resumo = hub.evaluate()       # JSON para o console
print(hub.prometheus_text())  # exposição Prometheus