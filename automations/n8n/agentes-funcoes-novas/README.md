# ORI SIEM — Pacote de Agentes n8n (v1.0.0)

Pacote único e delimitado de automação do ORI SIEM: **12 workflows n8n importáveis**,
2 agentes para cada uma das 6 funções novas da plataforma.

| Versão | Data       | Autor            | Status |
|--------|------------|------------------|--------|
| 1.0.0  | 2026-12-27 | Equipe ORI SIEM  | Estável |

## 1. Escopo

- 6 funções novas: Observabilidade, Causa Raiz (RCA), Discover/ORIQL,
  Risco de Entidades, Timeline Unificada + Hunting Assistido, Tiering (Hot/Cold/Frozen).
- 2 agentes por função = 12 workflows.
- Este repositório contém **apenas documentação**; os JSONs dos workflows ficam em `workflows/`.

## 2. Árvore do repositório

    ori-siem-agentes-n8n/
    ├── README.md
    ├── CHANGELOG.md
    ├── workflows/
    │   ├── ori-observabilidade-coleta-metricas.json
    │   ├── ori-observabilidade-relatorio-slo-diario.json
    │   ├── ori-rca-automatica-caso-critico.json
    │   ├── ori-rca-revisao-diaria-pendentes.json
    │   ├── ori-discover-buscas-salvas-agendadas.json
    │   ├── ori-discover-exportacao-agendada.json
    │   ├── ori-risco-entidades-recalculo-periodico.json
    │   ├── ori-risco-entidades-relatorio-semanal-ciso.json
    │   ├── ori-timeline-montagem-automatica-caso.json
    │   ├── ori-hunting-assistido-agendado-mitre.json
    │   ├── ori-tiering-migracao-automatica.json
    │   └── ori-tiering-restauracao-thaw-aprovacao.json
    └── docs/
        └── agentes/
            ├── ori-observabilidade-coleta-metricas.md
            ├── ori-observabilidade-relatorio-slo-diario.md
            ├── ori-rca-automatica-caso-critico.md
            ├── ori-rca-revisao-diaria-pendentes.md
            ├── ori-discover-buscas-salvas-agendadas.md
            ├── ori-discover-exportacao-agendada.md
            ├── ori-risco-entidades-recalculo-periodico.md
            ├── ori-risco-entidades-relatorio-semanal-ciso.md
            ├── ori-timeline-montagem-automatica-caso.md
            ├── ori-hunting-assistido-agendado-mitre.md
            ├── ori-tiering-migracao-automatica.md
            └── ori-tiering-restauracao-thaw-aprovacao.md

## 3. Índice dos 12 agentes

| # | Agente | Função | Gatilho |
|---|--------|--------|---------|
| 1 | ori-observabilidade-coleta-metricas | Observabilidade | Schedule 5 min |
| 2 | ori-observabilidade-relatorio-slo-diario | Observabilidade | Schedule 07:00 |
| 3 | ori-rca-automatica-caso-critico | RCA | Webhook POST |
| 4 | ori-rca-revisao-diaria-pendentes | RCA | Schedule 08:00 |
| 5 | ori-discover-buscas-salvas-agendadas | Discover/ORIQL | Schedule 1 h |
| 6 | ori-discover-exportacao-agendada | Discover/ORIQL | Webhook POST |
| 7 | ori-risco-entidades-recalculo-periodico | Risco de Entidades | Schedule 30 min |
| 8 | ori-risco-entidades-relatorio-semanal-ciso | Risco de Entidades | Schedule seg. 08:00 |
| 9 | ori-timeline-montagem-automatica-caso | Timeline | Webhook POST |
| 10 | ori-hunting-assistido-agendado-mitre | Hunting | Schedule 06:00 |
| 11 | ori-tiering-migracao-automatica | Tiering | Schedule 02:00 |
| 12 | ori-tiering-restauracao-thaw-aprovacao | Tiering | Webhook POST + Wait (aprovação) |

## 4. Regras de segurança (valem para os 12)

1. **Credenciais somente por variável de ambiente.** Nenhum token, senha ou chave no JSON.
   Uso exclusivo de `$env.*` nas expressões.
2. **`tenant_id` obrigatório em todo webhook.** Ausente ou vazio → HTTP 400, sem processar.
3. **Ação destrutiva somente com aprovação humana.** O agente 12 pausa em nó Wait
   e só executa o thaw com `decisao = "aprovado"`; expurgo é descartado pelo agente 11.
4. **Dados sintéticos.** Exemplos usam tenants `tnt-sint-01`, IPs `10.20.30.x`,
   hosts `srv-sint-*`, usuários `u.sint.*` e casos `CASE-2026-0001`.
5. **Log de falha.** Erros de integração registram em `/api/v1/observabilidade/falhas`.

## 5. Variáveis de ambiente

| Variável | Obrigatória | Exemplo (sintético) | Descrição |
|----------|-------------|---------------------|-----------|
| `ORI_API_URL` | Sim | `https://ori-api.sint.local` | Base URL da API do ORI SIEM |
| `ORI_API_TOKEN` | Sim | `sint-token-0000` | Token de serviço da API (nunca versionar) |
| `ORI_DEFAULT_TENANT` | Sim (agentes com schedule) | `tnt-sint-01` | Tenant padrão das execuções agendadas |
| `ORI_ALERT_WEBHOOK` | Sim (quem alerta) | `https://hooks.sint.local/ori` | Destino de alertas/relatórios |
| `ORI_APPROVER_EMAIL` | Sim (agentes 2, 8, 12) | `ciso@tnt-sint-01.sint.local` | Dono/CISO/aprovador |
| `ORI_EXPORT_SINK` | Sim (agente 6) | `s3://ori-sint-exports/tnt-sint-01` | Destino das exportações |

**Importante:** no n8n, definir `N8N_BLOCK_ENV_ACCESS_IN_NODE=false`,
senão `$env` é bloqueado nas expressões.

## 6. Endpoints consumidos

| Método | Endpoint | Agentes |
|--------|----------|---------|
| GET | `/api/v1/observabilidade/metricas` | 1 |
| GET | `/api/v1/observabilidade/slo/diario` | 2 |
| POST | `/api/v1/observabilidade/falhas` | 1,2,4,5,7,8,10,11 |
| POST | `/api/v1/rca/executar` | 3 |
| PATCH | `/api/v1/casos/{id}/rca` | 3 |
| GET | `/api/v1/rca/pendentes` | 4 |
| GET | `/api/v1/discover/buscas-salvas` | 5 |
| POST | `/api/v1/discover/executar` | 5 |
| POST | `/api/v1/discover/exportacoes` | 6 |
| POST | `/api/v1/risco/recalcular` | 7 |
| GET | `/api/v1/risco/relatorio/semanal` | 8 |
| POST | `/api/v1/casos/{id}/timeline/montar` | 9 |
| PATCH | `/api/v1/casos/{id}` | 9 |
| GET | `/api/v1/mitre/tecnicas/priorizadas` | 10 |
| POST | `/api/v1/hunting/executar` | 10 |
| PATCH | `/api/v1/casos/{id}/hunts` | 10 |
| POST | `/api/v1/tiering/plano-migracao` | 11 |
| POST | `/api/v1/tiering/migrar` | 11 |
| GET | `/api/v1/tiering/verificar-integridade` | 11 |
| POST | `/api/v1/tiering/thaw` | 12 |
| POST | `/api/v1/auditoria` | 12 |

## 7. Importação (procedimento geral)

1. No n8n: **Workflows → Import from File** e selecione o JSON.
2. Confirme que o workflow entra como **inativo** (todos vêm com `active: false`).
3. Ajuste, se necessário, o `path` do webhook (padrão = nome do agente).
4. Ative o workflow e valide com o teste descrito em cada documento.
5. Repita para os 12 arquivos.

## 8. Convenções

- Nome do workflow = nome do agente = `ori-<funcao>-<agente>`.
- Documento do agente = `docs/agentes/<nome-do-agente>.md`.
- Toda mudança entra no `CHANGELOG.md` com versão e data.