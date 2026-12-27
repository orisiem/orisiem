# ori-observabilidade-coleta-metricas

| Versão | Data | Changelog |
|--------|------|-----------|
| 1.0.0 | 2026-12-27 | Criação do agente: coleta periódica de métricas do pipeline com alerta por limite |

## 1. Objetivo
Coletar a cada 5 minutos as métricas de saúde do pipeline do ORI SIEM
(EPS, latência p95, filas, taxa de descarte) e disparar alerta ao dono
quando qualquer indicador cruzar o limite configurado.

## 2. Gatilho
Schedule Trigger — intervalo fixo de **5 minutos**.

## 3. Fluxo passo a passo
1. `A cada 5 min` dispara a execução.
2. `Contexto Tenant` define `tenant_id` (via `ORI_DEFAULT_TENANT`) e `janela_min = 5`.
3. `Coletar Metricas` chama `GET /api/v1/observabilidade/metricas` com Bearer token e header `X-Tenant-Id`.
4. `Acima do Limite` avalia três condições (combinador OR):
   descarte > 1% **ou** p95 > 3000 ms **ou** EPS < 50.
5. Verdadeiro → `Alertar Dono` envia POST ao `ORI_ALERT_WEBHOOK`.
6. Erro na coleta → `Registrar Falha` grava em `/observabilidade/falhas`.

## 4. Entradas e saídas
- **Entrada:** nenhuma (execução agendada).
- **Saída:** POST JSON no webhook de alerta; em erro, POST em `/api/v1/observabilidade/falhas`.
- **Payload de alerta:** `{tenant_id, tipo:"observabilidade", severidade:"alta", mensagem, dados}`.

## 5. Configuração
- Limites: editar o nó `Acima do Limite` (campos `rightValue`).
- Timeout da coleta: 15 s; retentativas: 3, intervalo 2 s.
- Frequência: alterar no nó `A cada 5 min`.

## 6. Variáveis de ambiente
`ORI_API_URL`, `ORI_API_TOKEN`, `ORI_DEFAULT_TENANT`, `ORI_ALERT_WEBHOOK`.

## 7. Endpoints
- `GET /api/v1/observabilidade/metricas`
- `POST /api/v1/observabilidade/falhas`

## 8. Regras de segurança
- Credenciais apenas por `$env` (Bearer token montado em expressão).
- Sem webhook de entrada; `tenant_id` vem de `ORI_DEFAULT_TENANT`.
- Somente leitura de métricas + notificação: nenhuma ação destrutiva.

## 9. Exemplo com dados sintéticos
Resposta simulada da API:

    {
      "tenant_id": "tnt-sint-01",
      "eps": 32.5,
      "p95_ms": 4100,
      "fila_pendente": 1820,
      "descarte_pct": 2.4,
      "host": "srv-sint-collector-01",
      "ip": "10.20.30.41"
    }

Resultado esperado: p95 > 3000 e EPS < 50 → alerta enviado.

## 10. Importação e teste
1. Importar `workflows/ori-observabilidade-coleta-metricas.json`.
2. Ativar o workflow e usar **Execute Workflow** uma vez.
3. Verificar: nó `Acima do Limite` com saída true (dados sintéticos acima do limite)
   e recebimento do POST no `ORI_ALERT_WEBHOOK`.
4. Teste negativo: alterar `p95_ms` para 800 e confirmar que não há alerta.