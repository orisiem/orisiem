PRAGMA foreign_keys = ON;

-- FONTES E COLETA -----------------------------------------------------------
CREATE TABLE IF NOT EXISTS cti_source (
  id             INTEGER PRIMARY KEY AUTOINCREMENT,
  tenant_id      TEXT NOT NULL,
  nome           TEXT NOT NULL,
  tipo           TEXT NOT NULL CHECK (tipo IN ('feed','api','arquivo','manual')),
  confiabilidade TEXT NOT NULL CHECK (confiabilidade IN ('A','B','C','D','E','F')),
  cadencia_min   INTEGER NOT NULL DEFAULT 1440,
  teto_disco_mb  INTEGER NOT NULL DEFAULT 64,
  url_hint       TEXT,
  ativo          INTEGER NOT NULL DEFAULT 1,
  etag           TEXT,
  last_modified  TEXT,
  ultima_coleta_em TEXT,
  bytes_usados   INTEGER NOT NULL DEFAULT 0,
  criado_em      TEXT NOT NULL,
  atualizado_em  TEXT NOT NULL,
  UNIQUE (tenant_id, nome)
);

CREATE TABLE IF NOT EXISTS cti_collection_run (
  id             INTEGER PRIMARY KEY AUTOINCREMENT,
  tenant_id      TEXT NOT NULL,
  source_id      INTEGER NOT NULL REFERENCES cti_source(id) ON DELETE CASCADE,
  iniciado_em    TEXT NOT NULL,
  finalizado_em  TEXT,
  status         TEXT NOT NULL,
  http_status    INTEGER,
  itens_lidos    INTEGER NOT NULL DEFAULT 0,
  itens_novos    INTEGER NOT NULL DEFAULT 0,
  itens_atualizados INTEGER NOT NULL DEFAULT 0,
  itens_suprimidos  INTEGER NOT NULL DEFAULT 0,
  itens_invalidos   INTEGER NOT NULL DEFAULT 0,
  bytes          INTEGER NOT NULL DEFAULT 0,
  etag_anterior  TEXT,
  etag_novo      TEXT,
  mensagem       TEXT
);

-- INDICADORES ---------------------------------------------------------------
CREATE TABLE IF NOT EXISTS cti_indicator (
  id             INTEGER PRIMARY KEY AUTOINCREMENT,
  tenant_id      TEXT NOT NULL,
  tipo           TEXT NOT NULL,
  valor          TEXT NOT NULL,
  valor_norm     TEXT NOT NULL,
  source_id      INTEGER NOT NULL REFERENCES cti_source(id) ON DELETE RESTRICT,
  chave_dedupe   TEXT NOT NULL,
  confianca_base INTEGER NOT NULL DEFAULT 50 CHECK (confianca_base BETWEEN 0 AND 100),
  confirmacoes   INTEGER NOT NULL DEFAULT 0,
  estado         TEXT NOT NULL DEFAULT 'ativo'
                 CHECK (estado IN ('ativo','expirado','revogado','em_revisao')),
  severidade     TEXT NOT NULL DEFAULT 'media',
  tlp            TEXT NOT NULL DEFAULT 'AMBER'
                 CHECK (tlp IN ('WHITE','GREEN','AMBER','RED')),
  ttl_dias       INTEGER NOT NULL DEFAULT 30,
  primeira_vez_visto TEXT NOT NULL,
  ultima_vez_visto   TEXT NOT NULL,
  expira_em      TEXT NOT NULL,
  referencia     TEXT,
  descricao      TEXT,
  falso_positivo INTEGER NOT NULL DEFAULT 0,
  revisao_motivo TEXT,
  criado_em      TEXT NOT NULL,
  atualizado_em  TEXT NOT NULL,
  UNIQUE (tenant_id, chave_dedupe)
);

CREATE TABLE IF NOT EXISTS cti_provenance (
  id             INTEGER PRIMARY KEY AUTOINCREMENT,
  tenant_id      TEXT NOT NULL,
  indicator_id   INTEGER NOT NULL REFERENCES cti_indicator(id) ON DELETE CASCADE,
  source_id      INTEGER NOT NULL,
  referencia     TEXT,
  visto_em       TEXT NOT NULL,
  confiabilidade TEXT,
  evidencia      TEXT,
  criado_em      TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS cti_allowlist (
  id         INTEGER PRIMARY KEY AUTOINCREMENT,
  tenant_id  TEXT NOT NULL,
  tipo       TEXT NOT NULL,
  valor_norm TEXT NOT NULL,
  motivo     TEXT,
  criado_por TEXT,
  criado_em  TEXT NOT NULL,
  ativo      INTEGER NOT NULL DEFAULT 1,
  UNIQUE (tenant_id, tipo, valor_norm)
);

CREATE TABLE IF NOT EXISTS cti_allowlist_suppression (
  id           INTEGER PRIMARY KEY AUTOINCREMENT,
  tenant_id    TEXT NOT NULL,
  allowlist_id INTEGER NOT NULL,
  indicator_id INTEGER NOT NULL,
  tipo         TEXT NOT NULL,
  valor_norm   TEXT NOT NULL,
  detalhe      TEXT,
  suprimido_em TEXT NOT NULL
);

-- ATORES, CAMPANHAS E TTPs --------------------------------------------------
CREATE TABLE IF NOT EXISTS cti_actor (
  id          INTEGER PRIMARY KEY AUTOINCREMENT,
  tenant_id   TEXT NOT NULL,
  nome        TEXT NOT NULL,
  aliases     TEXT,
  descricao   TEXT,
  sofisticacao TEXT,
  motivacao   TEXT,
  paises      TEXT,
  setores     TEXT,
  criado_em   TEXT NOT NULL,
  UNIQUE (tenant_id, nome)
);

CREATE TABLE IF NOT EXISTS cti_campaign (
  id        INTEGER PRIMARY KEY AUTOINCREMENT,
  tenant_id TEXT NOT NULL,
  nome      TEXT NOT NULL,
  aliases   TEXT,
  descricao TEXT,
  ator_id   INTEGER,
  inicio    TEXT,
  fim       TEXT,
  criado_em TEXT NOT NULL,
  UNIQUE (tenant_id, nome)
);

CREATE TABLE IF NOT EXISTS cti_indicator_link (
  id            INTEGER PRIMARY KEY AUTOINCREMENT,
  tenant_id     TEXT NOT NULL,
  indicator_id  INTEGER NOT NULL,
  entidade_tipo TEXT NOT NULL CHECK (entidade_tipo IN ('ator','campanha')),
  entidade_id   INTEGER NOT NULL,
  papel         TEXT NOT NULL DEFAULT 'indica',
  criado_em     TEXT NOT NULL,
  UNIQUE (tenant_id, indicator_id, entidade_tipo, entidade_id)
);

CREATE TABLE IF NOT EXISTS cti_ttp (
  id             INTEGER PRIMARY KEY AUTOINCREMENT,
  tenant_id      TEXT NOT NULL,
  ator_id        INTEGER,
  campaign_id    INTEGER,
  technique_id   TEXT NOT NULL,
  tecnica_nome   TEXT,
  tactic_id      TEXT,
  tatica_nome    TEXT,
  fonte          TEXT,
  criado_em      TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS cti_rule_coverage (
  id           INTEGER PRIMARY KEY AUTOINCREMENT,
  tenant_id    TEXT NOT NULL,
  technique_id TEXT NOT NULL,
  rule_id      TEXT NOT NULL,
  rule_name    TEXT,
  estado       TEXT NOT NULL DEFAULT 'ativa',
  criado_em    TEXT NOT NULL,
  UNIQUE (tenant_id, technique_id, rule_id)
);

-- ENRIQUECIMENTO, EVENTOS, CORRELAÇÃO E ALERTAS ------------------------------
CREATE TABLE IF NOT EXISTS cti_enrichment (
  id           INTEGER PRIMARY KEY AUTOINCREMENT,
  tenant_id    TEXT NOT NULL,
  indicator_id INTEGER NOT NULL,
  fonte        TEXT,
  reputacao    INTEGER,
  contexto     TEXT,
  first_seen   TEXT,
  last_seen    TEXT,
  criado_em    TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS cti_event (
  id                 INTEGER PRIMARY KEY AUTOINCREMENT,
  tenant_id          TEXT NOT NULL,
  event_uid          TEXT NOT NULL,
  ts                 TEXT NOT NULL,
  host               TEXT,
  ativo              TEXT,
  ativo_criticidade  INTEGER NOT NULL DEFAULT 3,
  src_ip             TEXT,
  dst_ip             TEXT,
  dominio            TEXT,
  url                TEXT,
  email              TEXT,
  hash_md5           TEXT,
  hash_sha1          TEXT,
  hash_sha256        TEXT,
  cve                TEXT,
  processo           TEXT,
  arquivo            TEXT,
  usuario            TEXT,
  acao               TEXT,
  extra              TEXT,
  criado_em          TEXT NOT NULL,
  UNIQUE (tenant_id, event_uid)
);

CREATE TABLE IF NOT EXISTS cti_alert (
  id            INTEGER PRIMARY KEY AUTOINCREMENT,
  tenant_id     TEXT NOT NULL,
  indicator_id  INTEGER NOT NULL,
  event_uid     TEXT NOT NULL,
  severidade    TEXT NOT NULL,
  score         REAL NOT NULL,
  motivo        TEXT,
  estado        TEXT NOT NULL DEFAULT 'nova'
                CHECK (estado IN ('nova','em_revisao','aceita','descartada')),
  criado_em     TEXT NOT NULL,
  revisado_em   TEXT,
  revisado_por  TEXT,
  decisao_motivo TEXT,
  UNIQUE (tenant_id, indicator_id, event_uid)
);

-- CAÇA (HUNTING) -------------------------------------------------------------
CREATE TABLE IF NOT EXISTS cti_hunt (
  id           INTEGER PRIMARY KEY AUTOINCREMENT,
  tenant_id    TEXT NOT NULL,
  nome         TEXT NOT NULL,
  hipotese     TEXT,
  technique_id TEXT,
  filtros      TEXT,
  escopo       TEXT,
  criado_por   TEXT,
  criado_em    TEXT NOT NULL,
  ativo        INTEGER NOT NULL DEFAULT 1
);

CREATE TABLE IF NOT EXISTS cti_hunt_result (
  id                     INTEGER PRIMARY KEY AUTOINCREMENT,
  tenant_id              TEXT NOT NULL,
  hunt_id                INTEGER NOT NULL,
  executado_em           TEXT NOT NULL,
  executado_por          TEXT,
  resultado              TEXT NOT NULL CHECK (resultado IN ('achado','sem_achado','inconclusivo')),
  achados                INTEGER NOT NULL DEFAULT 0,
  indicadores_avaliados  INTEGER NOT NULL DEFAULT 0,
  indicadores_reforcados INTEGER NOT NULL DEFAULT 0,
  observacao             TEXT
);

-- COMPARTILHAMENTO E DISTRIBUIÇÃO -------------------------------------------
CREATE TABLE IF NOT EXISTS cti_bundle (
  id               INTEGER PRIMARY KEY AUTOINCREMENT,
  tenant_id        TEXT NOT NULL,
  nome             TEXT NOT NULL,
  classificacao_tlp TEXT NOT NULL,
  origem           TEXT,
  conteudo         TEXT NOT NULL,
  conteudo_hash    TEXT NOT NULL,
  criado_em        TEXT NOT NULL,
  criado_por       TEXT
);

CREATE TABLE IF NOT EXISTS cti_distribution_collection (
  id                INTEGER PRIMARY KEY AUTOINCREMENT,
  tenant_id         TEXT NOT NULL,
  nome              TEXT NOT NULL,
  descricao         TEXT,
  classificacao_tlp TEXT NOT NULL,
  criado_em         TEXT NOT NULL,
  UNIQUE (tenant_id, nome)
);

CREATE TABLE IF NOT EXISTS cti_distribution_item (
  id             INTEGER PRIMARY KEY AUTOINCREMENT,
  tenant_id      TEXT NOT NULL,
  collection_id  INTEGER NOT NULL,
  bundle_id      INTEGER NOT NULL,
  publicado_em   TEXT NOT NULL,
  UNIQUE (tenant_id, collection_id, bundle_id)
);

-- WEBHOOKS (INTEGRAÇÃO) ------------------------------------------------------
CREATE TABLE IF NOT EXISTS cti_webhook (
  id                INTEGER PRIMARY KEY AUTOINCREMENT,
  tenant_id         TEXT NOT NULL,
  nome              TEXT NOT NULL,
  url               TEXT NOT NULL,
  evento            TEXT NOT NULL,
  limiar_confianca  INTEGER NOT NULL DEFAULT 80,
  ativo             INTEGER NOT NULL DEFAULT 1,
  criado_em         TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS cti_webhook_dispatch (
  id         INTEGER PRIMARY KEY AUTOINCREMENT,
  tenant_id  TEXT NOT NULL,
  webhook_id INTEGER NOT NULL,
  evento     TEXT NOT NULL,
  payload    TEXT,
  status     TEXT,
  criado_em  TEXT NOT NULL
);

-- INTEGRAÇÃO DFIR ------------------------------------------------------------
CREATE TABLE IF NOT EXISTS cti_dfir_case_ioc (
  id           INTEGER PRIMARY KEY AUTOINCREMENT,
  tenant_id    TEXT NOT NULL,
  caso_id      TEXT NOT NULL,
  ioc_tipo     TEXT NOT NULL,
  ioc_valor    TEXT NOT NULL,
  indicador_id INTEGER,
  criado_em    TEXT NOT NULL,
  UNIQUE (tenant_id, caso_id, ioc_tipo, ioc_valor)
);

-- AUDITORIA ENCADEADA POR HASH ----------------------------------------------
CREATE TABLE IF NOT EXISTS cti_audit (
  id           INTEGER PRIMARY KEY AUTOINCREMENT,
  tenant_id    TEXT NOT NULL,
  seq          INTEGER NOT NULL,
  ts           TEXT NOT NULL,
  usuario      TEXT NOT NULL,
  acao         TEXT NOT NULL,
  entidade     TEXT,
  entidade_id  TEXT,
  detalhe      TEXT,
  prev_hash    TEXT NOT NULL,
  hash         TEXT NOT NULL,
  UNIQUE (tenant_id, seq)
);

CREATE INDEX IF NOT EXISTS ix_ind_tenant_estado ON cti_indicator (tenant_id, estado);
CREATE INDEX IF NOT EXISTS ix_ind_tenant_tipo   ON cti_indicator (tenant_id, tipo);
CREATE INDEX IF NOT EXISTS ix_ind_tenant_exp    ON cti_indicator (tenant_id, expira_em);
CREATE INDEX IF NOT EXISTS ix_evt_tenant_uid    ON cti_event (tenant_id, event_uid);
CREATE INDEX IF NOT EXISTS ix_alert_tenant_est  ON cti_alert (tenant_id, estado);
CREATE INDEX IF NOT EXISTS ix_audit_tenant_seq  ON cti_audit (tenant_id, seq);