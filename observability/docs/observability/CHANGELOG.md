# Changelog — Observabilidade do ORI SIEM

## [1.0.0] — 2026-12-27

### Adicionado
- Registro de métricas thread-safe (counter, gauge, histograma) com limite de cardinalidade.
- Instrumentação do pipeline em 6 etapas com spans, tempos por etapa e trace id.
- EPS por fonte, filas com crescimento/min, descarte e quarentena.
- Saúde da plataforma: sondas de serviço, conectores e recursos do host (stdlib).
- SLI/SLO com orçamento de erro, burn ratio e MTTR operacional.
- Motor de alertas de observabilidade com dedupe, cooldown e resolução automática.
- Ponte `OriAlertBridge` para o pipeline de alertas do ORI.
- Exportação Prometheus (text 0.0.4) e OTLP/JSON (métricas e traces).
- Endpoint HTTP stdlib (`/metrics`, `/healthz`, `/api/observability/*`).
- Tela 17 do console no design system navy/ciano.
- 19 testes automatizados com `unittest` e dados sintéticos.
- Documentação de arquitetura, métricas/SLO, configuração, limitações e changelog.