# ori-tiering-migracao-automatica

| Versão | Data | Changelog |
|--------|------|-----------|
| 1.0.0 | 2026-12-27 | Criação do agente: migração automática Hot→Cold→Frozen com verificação de integridade |

## 1. Objetivo
Migrar automaticamente logs entre as camadas Hot, Cold e Frozen por idade
(padrão: Hot 7 dias, Cold 30 dias), sempre em modo cópia + verificação de integridade.

## 2. Gatilho
Schedule Trigger — cron `0 2 * * *` (diário às 02:00).

## 3. Fluxo passo a passo
1. `Diario 02h` dispara.
2. `Contexto Tenant` define `tenant_id`.
3. `Plano de Migracao` chama `POST /api/v1/tiering/plano-migracao`
   com `hot_dias:7`, `cold_dias:30`, `modo:"copia_e_verificacao"`.
4. `Validar Politica` (Code) mantém apenas ações `hot_para_cold` e `cold_para_frozen`.
   Ações de `expurgo` são descartadas (exigem aprovação humana, fora deste agente).
5. `Migrar Camada` chama `POST /api/v1/tiering/migrar`.
6. `Verificar Integridade` chama `GET /api/v1/tiering/verificar-integridade?acao_id=...`.
7. `Integridade OK` — se falso, `Alertar Divergencia` dispara alerta crítico.
8. Falha em qualquer etapa → `Registrar Falha`.

## 4. Entradas e saídas
- **Entrada:** nenhuma.
- **Saída:** migração registrada, verificação de integridade e alerta em caso de divergência.

## 5. Configuração
- Idades das camadas no nó `Plano de Migracao` (`hot_dias`, `cold_dias`).
- Modo sempre `copia_e_verificacao` (não usar exclusão direta).
- Timeouts: plano 60 s, migração 120 s, verificação 60 s.

## 6. Variáveis de ambiente
`ORI_API_URL`, `ORI_API_TOKEN`, `ORI_DEFAULT_TENANT`, `ORI_ALERT_WEBHOOK`.

## 7. Endpoints
- `POST /api/v1/tiering/plano-migracao`
- `POST /api/v1/tiering/migrar`
- `GET /api/v1/tiering/verificar-integridade`
- `POST /api/v1/observabilidade/falhas`

## 8. Regras de segurança
- Credenciais apenas por `$env`.
- **Ação destrutiva bloqueada por design:** expurgo é descartado no nó `Validar Politica`;
  exclusão só ocorre via agente 12 (com aprovação humana).
- Migração sempre em cópia + verificação; divergência gera alerta crítico.
- `tenant_id` no header de todas as chamadas.

## 9. Exemplo com dados sintéticos
Plano recebido:

    {
      "tenant_id": "tnt-sint-01",
      "acoes": [
        {"id":"act-sint-01","tipo":"hot_para_cold","indices":["ori-sint-2026.11"],
         "bytes":10737418240},
        {"id":"act-sint-02","tipo":"expurgo","indices":["ori-sint-2025.01"],"bytes":5368709120}
      ]
    }

Resultado esperado: apenas `act-sint-01` migrado; `act-sint-02` (expurgo) descartado.

## 10. Importação e teste
1. Importar o JSON e ativar.
2. Executar manualmente e conferir que o item de expurgo não aparece no nó `Migrar Camada`.
3. Simular `integridade_ok: false` e confirmar o alerta crítico.