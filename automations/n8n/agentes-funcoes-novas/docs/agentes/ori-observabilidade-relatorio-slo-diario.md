# ori-observabilidade-relatorio-slo-diario

| Versão | Data | Changelog |
|--------|------|-----------|
| 1.0.0 | 2026-12-27 | Criação do agente: relatório diário de SLOs para o dono |

## 1. Objetivo
Enviar diariamente ao dono do tenant um relatório consolidado de SLOs:
disponibilidade, latência p95, taxa de descarte e MTTR do dia anterior.

## 2. Gatilho
Schedule Trigger — cron `0 7 * * *` (diário às 07:00).

## 3. Fluxo passo a passo
1. `Diario 07h` dispara a execução.
2. `Contexto Tenant` define `tenant_id` e `periodo` (data de ontem, `yyyy-MM-dd`).
3. `Buscar SLOs` chama `GET /api/v1/observabilidade/slo/diario?data=<periodo>`.
4. `Montar Relatorio` (Code) monta o texto com disponibilidade, p95, descarte, MTTR e incidentes abertos.
5. `Enviar ao Dono` faz POST ao webhook de alerta com `canal:"email"` e destinatário `ORI_APPROVER_EMAIL`.
6. Erro na busca → `Registrar Falha`.

## 4. Entradas e saídas
- **Entrada:** nenhuma.
- **Saída:** POST `{canal, para, assunto, corpo, tenant_id}` no `ORI_ALERT_WEBHOOK`.

## 5. Configuração
- Horário: cron no nó `Diario 07h`.
- Destinatário: variável `ORI_APPROVER_EMAIL`.
- Timeout da busca: 20 s; retentativas: 3, intervalo 3 s.

## 6. Variáveis de ambiente
`ORI_API_URL`, `ORI_API_TOKEN`, `ORI_DEFAULT_TENANT`, `ORI_ALERT_WEBHOOK`, `ORI_APPROVER_EMAIL`.

## 7. Endpoints
- `GET /api/v1/observabilidade/slo/diario`
- `POST /api/v1/observabilidade/falhas`

## 8. Regras de segurança
- Credenciais apenas por `$env`; destinatário nunca fixo no JSON.
- Relatório é somente leitura + notificação; nenhuma ação destrutiva.
- `tenant_id` sempre no header e no corpo da notificação.

## 9. Exemplo com dados sintéticos
Resposta simulada:

    {
      "tenant_id": "tnt-sint-01",
      "data": "2026-12-26",
      "disponibilidade_pct": 99.72,
      "p95_ms": 1240,
      "descarte_pct": 0.31,
      "mttr_min": 42,
      "incidentes_abertos": 3
    }

Corpo gerado:

    SLO diario - tnt-sint-01
    Data: 2026-12-26
    Disponibilidade: 99.72%
    P95 latencia: 1240 ms
    Descarte: 0.31%
    MTTR: 42 min
    Incidentes abertos: 3

## 10. Importação e teste
1. Importar o JSON e ativar.
2. Executar manualmente (**Execute Workflow**).
3. Conferir o nó `Montar Relatorio` com o texto acima e o POST no webhook.
4. Simular falha da API (URL inválida em ambiente de teste) e confirmar o registro em `/observabilidade/falhas`.