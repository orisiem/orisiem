# ori-rca-revisao-diaria-pendentes

| Versão | Data | Changelog |
|--------|------|-----------|
| 1.0.0 | 2026-12-27 | Criação do agente: revisão diária de RCA pendente de confirmação |

## 1. Objetivo
Revisar diariamente os casos cuja RCA está pendente de confirmação e cobrar
o responsável designado, reduzindo casos parados sem validação humana.

## 2. Gatilho
Schedule Trigger — cron `0 8 * * *` (diário às 08:00).

## 3. Fluxo passo a passo
1. `Diario 08h` dispara.
2. `Contexto Tenant` define `tenant_id`.
3. `Buscar Pendentes` chama `GET /api/v1/rca/pendentes`.
4. `Cobrar Responsavel` (Code) filtra `rca_status = "pendente_confirmacao"`
   e gera um item por caso.
5. `Notificar Responsavel` envia um POST por caso ao `ORI_ALERT_WEBHOOK`.
6. Falha na busca ou na notificação → `Registrar Falha`.

## 4. Entradas e saídas
- **Entrada:** nenhuma.
- **Saída:** N notificações `{tipo:"rca_revisao", tenant_id, caso_id, responsavel, dias_aberto, mensagem, severidade}`.

## 5. Configuração
- Horário no nó `Diario 08h`.
- Filtro de status no nó `Cobrar Responsavel` (campo `rca_status`).
- Timeout da busca: 20 s; retentativas: 3.

## 6. Variáveis de ambiente
`ORI_API_URL`, `ORI_API_TOKEN`, `ORI_DEFAULT_TENANT`, `ORI_ALERT_WEBHOOK`.

## 7. Endpoints
- `GET /api/v1/rca/pendentes`
- `POST /api/v1/observabilidade/falhas`

## 8. Regras de segurança
- Credenciais apenas por `$env`.
- Somente leitura + cobrança por notificação; nenhuma ação destrutiva.
- `tenant_id` propagado em cada notificação.

## 9. Exemplo com dados sintéticos
Resposta simulada:

    {
      "tenant_id": "tnt-sint-01",
      "casos": [
        {"caso_id":"CASE-2026-0003","rca_status":"pendente_confirmacao",
         "responsavel":"u.sint.analista1","dias_aberto":4,"severidade":"alta"},
        {"caso_id":"CASE-2026-0004","rca_status":"confirmada",
         "responsavel":"u.sint.analista2","dias_aberto":1,"severidade":"media"}
      ]
    }

Resultado esperado: apenas `CASE-2026-0003` gera notificação.

## 10. Importação e teste
1. Importar o JSON e ativar.
2. Executar manualmente e conferir que só o caso pendente gerou notificação.
3. Testar com lista vazia (`casos: []`) e confirmar que nada é enviado.