# ori-discover-buscas-salvas-agendadas

| Versão | Data | Changelog |
|--------|------|-----------|
| 1.0.0 | 2026-12-27 | Criação do agente: hunts recorrentes via buscas salvas em ORIQL |

## 1. Objetivo
Executar de hora em hora as buscas salvas agendadas em ORIQL (hunts recorrentes)
e gerar alerta somente quando houver resultado, evitando ruído.

## 2. Gatilho
Schedule Trigger — a cada **1 hora**.

## 3. Fluxo passo a passo
1. `A cada hora` dispara.
2. `Contexto Tenant` define `tenant_id`.
3. `Listar Buscas Salvas` chama `GET /api/v1/discover/buscas-salvas?agendadas=true`.
4. `Executar ORIQL` (Code) mantém apenas `agendada = true` e cria um item por busca.
5. `Rodar Busca` chama `POST /api/v1/discover/executar` para cada busca.
6. `Houve Resultado` testa `total > 0`.
7. Verdadeiro → `Alertar Hunt` envia `{tipo:"discover_hunt", total, amostra}` ao webhook.
8. Erro em listagem ou execução → `Registrar Falha`.

## 4. Entradas e saídas
- **Entrada:** nenhuma.
- **Saída:** alerta apenas para buscas com resultado; amostra das 5 primeiras linhas.

## 5. Configuração
- Frequência no nó `A cada hora`.
- Quantidade de amostra: ajustar `slice(0,5)` no nó `Alertar Hunt`.
- Timeout da execução ORIQL: 30 s; retentativas: 2.

## 6. Variáveis de ambiente
`ORI_API_URL`, `ORI_API_TOKEN`, `ORI_DEFAULT_TENANT`, `ORI_ALERT_WEBHOOK`.

## 7. Endpoints
- `GET /api/v1/discover/buscas-salvas`
- `POST /api/v1/discover/executar`
- `POST /api/v1/observabilidade/falhas`

## 8. Regras de segurança
- Credenciais apenas por `$env`.
- Consultas ORIQL somente leitura; nenhuma ação destrutiva.
- `tenant_id` obrigatório no header de cada chamada e no alerta.

## 9. Exemplo com dados sintéticos
Busca salva:

    {
      "tenant_id": "tnt-sint-01",
      "busca_id": "hunt-sint-001",
      "nome": "Login fora do horario",
      "oriql": "event.category:authentication AND event.outcome:failure",
      "ultima_execucao": "2026-12-26T23:00:00Z"
    }

Retorno da execução:

    {"tenant_id":"tnt-sint-01","busca_id":"hunt-sint-001","total":7,
     "eventos":[{"user":"u.sint.analista3","ip":"10.20.30.90","host":"srv-sint-vpn-01"}]}

Resultado esperado: alerta de hunt com `total: 7`.

## 10. Importação e teste
1. Importar o JSON e ativar.
2. Executar manualmente com uma busca sintética que retorne 0 itens: nenhum alerta.
3. Executar com busca que retorne 7 itens: um alerta por busca.