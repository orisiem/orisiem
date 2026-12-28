# Arquitetura — Módulo CTI do ORI SIEM (`ori_cti_pro`)

## Visão geral
Fluxo em camadas, sem dependências externas:

    Fontes → Coleta (ETag/If-Modified-Since) → Normalização canônica → Dedupe
      → Allowlist → Indicador (confiança + TTL) → Correlação com eventos
      → Alertas → Fila de revisão → Relatórios / Compartilhamento / Distribuição

## Camadas e módulos
- `core.py` — erros, RBAC por papel, relógio injetável e auditoria encadeada.
- `db.py` — conexão SQLite única; esquema em `sql/schema_cti_pro.sql`.
- `canonical.py` — 13 tipos canônicos, normalização/validação e chave de dedupe.
- `sources.py` — cadastro de fontes (feed/api/arquivo/manual, confiabilidade A–F, cadência, teto de disco).
- `collect.py` — coleta agendada, HTTP condicional, interpretação JSON/JSONL/CSV, transporte injetável.
- `lifecycle.py` — decaimento exponencial por meia-vida, severidade e expiração.
- `indicators.py` — ciclo de vida (ativo, expirado, revogado, em_revisão), proveniência, FP com justificativa.
- `allowlist.py` — supressão com registro em `cti_allowlist_suppression`.
- `attack_matrix.py` — catálogo público de táticas/técnicas (29 técnicas, 14 táticas) e TTPs por tenant.
- `actors.py` — atores, campanhas e vínculos (grafo indicador ↔ campanha ↔ ator).
- `coverage.py` — cobertura de detecção por técnica, lacunas e mapa de calor.
- `enrich.py` — reputação, contexto e first/last seen cruzado.
- `correlate.py` — match exato, CIDR e domínio pai; alertas; fila de revisão.
- `hunting.py` — hipóteses vinculadas a técnicas, execução e feedback de confiança.
- `sharing.py` — bundle STIX-like próprio com TLP respeitado na exportação e importação idempotente.
- `distribution.py` — coleções internas por tenant e consulta filtrada por TLP.
- `reports.py` — relatórios executivo e técnico em JSON e HTML imprimível autocontido.
- `screens.py` — esquema de dados da tela de CTI do console.
- `integrations.py` — contratos com Feeds, Regras, Discover/ORIQL, scanner de vulnerabilidades, DFIR e webhooks.
- `seed.py` / `cli.py` / `install_cti_pro.py` — semeadura, linha de comando e instalador.

## Multi-tenant e segurança
- `tenant_id` é obrigatório em toda `Sessao` e em toda consulta SQL.
- RBAC por papel: `admin_tenant`, `gestor_cti`, `analista_cti`, `analista_soc`, `leitor_cti`, `coletor`.
- Auditoria encadeada: `hash = sha256(prev_hash + "|" + json_canonico(registro))`, por tenant,
  com `verificar_cadeia()` apontando a primeira quebra.
- Zero rede real: `TransporteNulo` é o padrão; testes usam `TransporteFalso`.

## Modelo de dados (resumo)
Tabelas principais: `cti_source`, `cti_collection_run`, `cti_indicator`, `cti_provenance`,
`cti_allowlist`, `cti_allowlist_suppression`, `cti_actor`, `cti_campaign`, `cti_indicator_link`,
`cti_ttp`, `cti_rule_coverage`, `cti_enrichment`, `cti_event`, `cti_alert`, `cti_hunt`,
`cti_hunt_result`, `cti_bundle`, `cti_distribution_collection`, `cti_distribution_item`,
`cti_webhook`, `cti_webhook_dispatch`, `cti_dfir_case_ioc`, `cti_audit`.