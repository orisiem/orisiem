# ori-risco-entidades-relatorio-semanal-ciso

| Versão | Data | Changelog |
|--------|------|-----------|
| 1.0.0 | 2026-12-27 | Criação do agente: relatório semanal de entidades em risco para o CISO |

## 1. Objetivo
Enviar toda segunda-feira ao CISO um relatório semanal das entidades em risco,
com totais por faixa e o top 10 por score.

## 2. Gatilho
Schedule Trigger — cron `0 8 * * 1` (segunda-feira, 08:00).

## 3. Fluxo passo a passo
1. `Segunda 08h` dispara.
2. `Contexto Tenant` define `tenant_id`.
3. `Relatorio Semanal` chama `GET /api/v1/risco/relatorio/semanal`.
4. `Montar Resumo CISO` (Code) consolida totais e top 10 entidades.
5. `Enviar ao CISO` faz POST ao webhook com `canal:"email"` e destinatário `ORI_APPROVER_EMAIL`.
6. Erro na coleta → `Registrar Falha`.

## 4. Entradas e saídas
- **Entrada:** nenhuma.
- **Saída:** e-mail/webhook com resumo semanal.

## 5. Configuração
- Dia/hora no nó `Segunda 08h`.
- Quantidade do top: ajustar `slice(0,10)`.
- Timeout: 30 s; retentativas: 3.

## 6. Variáveis de ambiente
`ORI_API_URL`, `ORI_API_TOKEN`, `ORI_DEFAULT_TENANT`, `ORI_ALERT_WEBHOOK`, `ORI_APPROVER_EMAIL`.

## 7. Endpoints
- `GET /api/v1/risco/relatorio/semanal`
- `POST /api/v1/observabilidade/falhas`

## 8. Regras de segurança
- Credenciais apenas por `$env`; destinatário sempre por variável.
- Somente leitura + relatório; nenhuma ação destrutiva.
- `tenant_id` no header e no corpo.

## 9. Exemplo com dados sintéticos
Resposta simulada:

    {
      "tenant_id": "tnt-sint-01",
      "semana": "2026-W52",
      "totais": {"critica": 2, "alta": 5, "media": 11},
      "entidades": [
        {"entidade":"u.sint.servico_backup","tipo":"user","score":88,"faixa":"critica"},
        {"entidade":"srv-sint-files-03","tipo":"host","score":74,"faixa":"alta"}
      ]
    }

## 10. Importação e teste
1. Importar o JSON e ativar.
2. Executar manualmente e conferir o corpo do resumo e o POST.
3. Confirmar que o destinatário vem de `ORI_APPROVER_EMAIL`.