# ori-hunting-assistido-agendado-mitre

| Versão | Data | Changelog |
|--------|------|-----------|
| 1.0.0 | 2026-12-27 | Criação do agente: hunts assistidos agendados por técnica MITRE com veredito no caso |

## 1. Objetivo
Executar diariamente hunts assistidos com base nas técnicas MITRE priorizadas
para o tenant e registrar o veredito de cada hunt no caso correspondente.

## 2. Gatilho
Schedule Trigger — cron `0 6 * * *` (diário às 06:00).

## 3. Fluxo passo a passo
1. `Diario 06h` dispara.
2. `Contexto Tenant` define `tenant_id`.
3. `Tecnicas MITRE` chama `GET /api/v1/mitre/tecnicas/priorizadas`.
4. `Selecionar Tecnicas` (Code) escolhe as 3 primeiras técnicas e gera um item por técnica.
5. `Hunt Assistido` chama `POST /api/v1/hunting/executar` por técnica.
6. `Registrar Veredito` faz `PATCH /api/v1/casos/{caso_id}/hunts` com veredito, confiança e evidências.
7. Falha em qualquer etapa → `Registrar Falha`.

## 4. Entradas e saídas
- **Entrada:** nenhuma.
- **Saída:** veredito registrado em cada caso (`hunts`).
- **Vereditos previstos:** `verdadeiro_positivo`, `falso_positivo`, `inconclusivo`.

## 5. Configuração
- Quantidade de técnicas por execução: ajustar `slice(0,3)`.
- Horário no nó `Diario 06h`.
- Timeout do hunt: 45 s; retentativas: 2.

## 6. Variáveis de ambiente
`ORI_API_URL`, `ORI_API_TOKEN`, `ORI_DEFAULT_TENANT`.

## 7. Endpoints
- `GET /api/v1/mitre/tecnicas/priorizadas`
- `POST /api/v1/hunting/executar`
- `PATCH /api/v1/casos/{id}/hunts`
- `POST /api/v1/observabilidade/falhas`

## 8. Regras de segurança
- Credenciais apenas por `$env`.
- Hunt é consulta; o registro de veredito é anexo ao caso, sem exclusão.
- `tenant_id` no header de todas as chamadas.

## 9. Exemplo com dados sintéticos
Técnicas priorizadas:

    {
      "tenant_id": "tnt-sint-01",
      "tecnicas": [
        {"technique_id":"T1071.001","nome":"Web Protocols","caso_id":"CASE-2026-0001"},
        {"technique_id":"T1059.001","nome":"PowerShell","caso_id":"CASE-2026-0006"}
      ]
    }

Veredito registrado:

    {"tenant_id":"tnt-sint-01","tecnica":"T1071.001","veredito":"verdadeiro_positivo",
     "confianca":0.82,"evidencias":["srv-sint-app-07 -> 10.20.30.99"]}

## 10. Importação e teste
1. Importar o JSON e ativar.
2. Executar manualmente e conferir os PATCHes nos casos.
3. Simular `tecnicas: []` e confirmar que nada é executado.