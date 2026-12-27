# Changelog — ORI SIEM / Agentes n8n

Formato baseado em Keep a Changelog. Versionamento semântico.

## [1.0.0] - 2026-12-27

### Adicionado
- Pacote único de 12 workflows n8n, 2 por função nova do ORI SIEM.
- Observabilidade: `ori-observabilidade-coleta-metricas`, `ori-observabilidade-relatorio-slo-diario`.
- RCA: `ori-rca-automatica-caso-critico`, `ori-rca-revisao-diaria-pendentes`.
- Discover/ORIQL: `ori-discover-buscas-salvas-agendadas`, `ori-discover-exportacao-agendada`.
- Risco de Entidades: `ori-risco-entidades-recalculo-periodico`, `ori-risco-entidades-relatorio-semanal-ciso`.
- Timeline/Hunting: `ori-timeline-montagem-automatica-caso`, `ori-hunting-assistido-agendado-mitre`.
- Tiering: `ori-tiering-migracao-automatica`, `ori-tiering-restauracao-thaw-aprovacao`.
- Documentação por agente em `docs/agentes/` com objetivo, gatilho, fluxo, entradas/saídas,
  configuração, variáveis, endpoints, regras de segurança, exemplos sintéticos e teste.
- README geral com índice, árvore do repositório, variáveis e procedimento de importação.

### Segurança
- Credenciais exclusivamente por variáveis de ambiente (`$env`), sem segredos no JSON.
- `tenant_id` obrigatório e validado nos webhooks (agentes 3, 6, 9, 12).
- Aprovação humana obrigatória para thaw (agente 12) e expurgo bloqueado (agente 11).

### Notas
- Requer `N8N_BLOCK_ENV_ACCESS_IN_NODE=false` no ambiente do n8n.
- Todos os workflows são importados com `active: false`.