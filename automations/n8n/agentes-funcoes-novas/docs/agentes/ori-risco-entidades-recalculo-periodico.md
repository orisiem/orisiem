# ori-risco-entidades-recalculo-periodico

| Versão | Data | Changelog |
|--------|------|-----------|
| 1.0.0 | 2026-12-27 | Criação do agente: recálculo periódico de risk scoring com alerta de faixa alta/crítica |

## 1. Objetivo
Recalcular a cada 30 minutos o risk scoring de entidades 
e alertar quando uma entidade entrar em faixa **alta** ou **crítica**.

## 2. Gatilho
Schedule Trigger — a cada **30 minutos**.

## 3. Fluxo passo a passo
1. `A cada 30 min` dispara.
2. `Contexto Tenant` define `tenant_id`.
3. `Recalcular Risco` chama `POST /api/v1/risco/recalcular` com `engine:"elastic-cortex"`.
4. `Entidades em Faixa Alta` (Code) filtra `faixa` em `alta`/`critica`.
5. `Alertar Entidade` envia um POST por entidade ao `ORI_ALERT_WEBHOOK`.
6. Erro no recálculo ou no alerta → `Registrar Falha`.

## 4. Entradas e saídas
- **Entrada:** nenhuma.
- **Saída:** alertas `{tipo:"risco_entidade", entidade, score, faixa, motivos}`.

## 5. Configuração
- Frequência no nó `A cada 30 min`.
- Faixas monitoradas no nó `Entidades em Faixa Alta`.
- Timeout do recálculo: 60 s; retentativas: 3, intervalo 5 s.

## 6. Variáveis de ambiente
`ORI_API_URL`, `ORI_API_TOKEN`, `ORI_DEFAULT_TENANT`, `ORI_ALERT_WEBHOOK`.

## 7. Endpoints
- `POST /api/v1/risco/recalcular`
- `POST /api/v1/observabilidade/falhas`

## 8. Regras de segurança
- Credenciais apenas por `$env`.
- Recálculo de score não altera dados de origem; nenhuma ação destrutiva.
- `tenant_id` no header e em cada alerta.

## 9. Exemplo com dados sintéticos
Resposta simulada:

    {
      "tenant_id": "tnt-sint-01",
      "entidades": [
        {"entidade":"u.sint.servico_backup","tipo":"user","score":88,"faixa":"critica",
         "motivos":["acesso anômalo","volume fora do padrão"]},
        {"entidade":"srv-sint-db-02","tipo":"host","score":54,"faixa":"media","motivos":["pico de conexões"]}
      ]
    }

Resultado esperado: alerta apenas para `u.sint.servico_backup` (faixa crítica).

## 10. Importação e teste
1. Importar o JSON e ativar.
2. Executar manualmente e conferir um único alerta (entidade crítica).
3. Testar cenário sem entidades em faixa alta e confirmar zero alertas.