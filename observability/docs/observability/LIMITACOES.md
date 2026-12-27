# Limitações conhecidas e roadmap

## Limitações (v1.0.0)

1. **SLIs cumulativos desde o início do processo** — janelas reais são
   resolvidas por `rate()`/`increase()` no backend Prometheus a partir dos
   scrapes. O MTTR usa janela real de tempo.
2. **Histograma com buckets fixos** — quantis são aproximados por interpolação
   linear e valores acima do maior bucket não contam como "dentro da meta".
3. **Estado em memória** — métricas, traces e alertas não sobrevivem a
   reinícios; persistência é responsabilidade do backend de séries temporais.
4. **Alertas avaliados sob demanda** — `hub.evaluate()` precisa ser chamado por
   um laço periódico externo (o agendador do ORI); não há thread própria.
5. **CPU via loadavg** — em contêineres o loadavg reflete o host; a métrica é
   indicativa.
6. **Sem autenticação embutida** no endpoint HTTP.
7. **Console consome apenas o summary**; detalhes por trace usam a rota
   `/api/observability/traces/<id>`.

## Roadmap

- Persistência opcional (SQLite/WAL) de traces e alertas.
- Exportador OTLP de logs (alertas de observabilidade como log records).
- Correlação nativa trace × alerta de segurança no modelo canônico.
- Regras de burn-rate multi-janela (1 h / 6 h / 3 d).