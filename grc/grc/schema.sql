-- ORI SIEM — módulo GRC — esquema relacional (SQLite 3)
PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS tenants (
  id         TEXT PRIMARY KEY,
  name       TEXT NOT NULL,
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS frameworks (
  id          TEXT PRIMARY KEY,
  tenant_id   TEXT REFERENCES tenants(id) ON DELETE CASCADE,
  code        TEXT NOT NULL,
  name        TEXT NOT NULL,
  kind        TEXT NOT NULL,
  version     TEXT,
  issuer      TEXT,
  description TEXT,
  origin      TEXT NOT NULL DEFAULT 'catalogo',
  created_at  TEXT NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS ux_fw_global ON frameworks(code) WHERE tenant_id IS NULL;
CREATE UNIQUE INDEX IF NOT EXISTS ux_fw_tenant ON frameworks(tenant_id, code) WHERE tenant_id IS NOT NULL;

CREATE TABLE IF NOT EXISTS catalog_controls (
  id           INTEGER PRIMARY KEY AUTOINCREMENT,
  framework_id TEXT NOT NULL REFERENCES frameworks(id) ON DELETE CASCADE,
  code         TEXT NOT NULL,
  theme        TEXT,
  title        TEXT NOT NULL,
  objective    TEXT,
  UNIQUE (framework_id, code)
);

CREATE TABLE IF NOT EXISTS internal_controls (
  id           TEXT PRIMARY KEY,
  tenant_id    TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  code         TEXT NOT NULL,
  title        TEXT NOT NULL,
  description  TEXT,
  owner        TEXT NOT NULL,
  frequency    TEXT NOT NULL,
  control_type TEXT NOT NULL,
  automation   TEXT NOT NULL,
  status       TEXT NOT NULL DEFAULT 'nao_implementado',
  status_note  TEXT,
  created_at   TEXT NOT NULL,
  updated_at   TEXT NOT NULL,
  UNIQUE (tenant_id, code)
);

CREATE TABLE IF NOT EXISTS control_mappings (
  id                  TEXT PRIMARY KEY,
  tenant_id           TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  internal_control_id TEXT NOT NULL REFERENCES internal_controls(id) ON DELETE CASCADE,
  framework_id        TEXT NOT NULL REFERENCES frameworks(id) ON DELETE CASCADE,
  catalog_code        TEXT NOT NULL,
  equivalence         TEXT NOT NULL DEFAULT 'total',
  rationale           TEXT,
  created_by          TEXT NOT NULL,
  created_at          TEXT NOT NULL,
  UNIQUE (internal_control_id, framework_id, catalog_code)
);

CREATE TABLE IF NOT EXISTS evidence (
  id                  TEXT PRIMARY KEY,
  tenant_id           TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  internal_control_id TEXT REFERENCES internal_controls(id) ON DELETE SET NULL,
  title               TEXT NOT NULL,
  reference           TEXT NOT NULL,
  sha256              TEXT NOT NULL,
  collected_at        TEXT NOT NULL,
  collected_by        TEXT NOT NULL,
  valid_until         TEXT,
  notes               TEXT,
  created_at          TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS audit_programs (
  id            TEXT PRIMARY KEY,
  tenant_id     TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  name          TEXT NOT NULL,
  scope         TEXT NOT NULL,
  framework_ids TEXT NOT NULL,
  period_start  TEXT NOT NULL,
  period_end    TEXT NOT NULL,
  team          TEXT,
  lead          TEXT NOT NULL,
  criteria      TEXT,
  status        TEXT NOT NULL DEFAULT 'planejado',
  created_by    TEXT NOT NULL,
  created_at    TEXT NOT NULL,
  closed_at     TEXT,
  closed_by     TEXT,
  report_hash   TEXT
);

CREATE TABLE IF NOT EXISTS audit_schedule (
  id            TEXT PRIMARY KEY,
  tenant_id     TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  program_id    TEXT NOT NULL REFERENCES audit_programs(id) ON DELETE CASCADE,
  activity      TEXT NOT NULL,
  responsible   TEXT NOT NULL,
  planned_start TEXT NOT NULL,
  planned_end   TEXT NOT NULL,
  status        TEXT NOT NULL DEFAULT 'planejado'
);

CREATE TABLE IF NOT EXISTS audit_checklist (
  id                  TEXT PRIMARY KEY,
  tenant_id           TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  program_id          TEXT NOT NULL REFERENCES audit_programs(id) ON DELETE CASCADE,
  item_no             INTEGER NOT NULL,
  framework_id        TEXT NOT NULL REFERENCES frameworks(id),
  catalog_code        TEXT NOT NULL,
  theme               TEXT,
  question            TEXT NOT NULL,
  internal_control_id TEXT,
  conclusion          TEXT NOT NULL DEFAULT 'nao_testado',
  tested_by           TEXT,
  tested_at           TEXT,
  evidence_ref        TEXT,
  notes               TEXT,
  UNIQUE (program_id, framework_id, catalog_code)
);

CREATE TABLE IF NOT EXISTS pbc_requests (
  id           TEXT PRIMARY KEY,
  tenant_id    TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  program_id   TEXT NOT NULL REFERENCES audit_programs(id) ON DELETE CASCADE,
  ref          TEXT NOT NULL,
  description  TEXT NOT NULL,
  control_ref  TEXT,
  due_date     TEXT NOT NULL,
  owner        TEXT NOT NULL,
  status       TEXT NOT NULL DEFAULT 'solicitada',
  requested_by TEXT NOT NULL,
  requested_at TEXT NOT NULL,
  submitted_at TEXT,
  evidence_id  TEXT REFERENCES evidence(id),
  notes        TEXT,
  UNIQUE (program_id, ref)
);

CREATE TABLE IF NOT EXISTS audit_interviews (
  id             TEXT PRIMARY KEY,
  tenant_id      TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  program_id     TEXT NOT NULL REFERENCES audit_programs(id) ON DELETE CASCADE,
  interviewee    TEXT NOT NULL,
  role           TEXT,
  interview_date TEXT NOT NULL,
  topic          TEXT,
  notes          TEXT,
  performed_by   TEXT NOT NULL,
  created_at     TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS audit_findings (
  id                  TEXT PRIMARY KEY,
  tenant_id           TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  program_id          TEXT REFERENCES audit_programs(id) ON DELETE SET NULL,
  code                TEXT NOT NULL,
  title               TEXT NOT NULL,
  category            TEXT NOT NULL,
  severity            TEXT NOT NULL,
  condition           TEXT NOT NULL,
  criteria            TEXT,
  root_cause          TEXT,
  recommendation      TEXT,
  source              TEXT NOT NULL DEFAULT 'auditoria',
  source_ref          TEXT,
  internal_control_id TEXT,
  checklist_item_id   TEXT,
  status              TEXT NOT NULL DEFAULT 'aberto',
  created_by          TEXT NOT NULL,
  created_at          TEXT NOT NULL,
  approved_by         TEXT,
  approved_at         TEXT,
  closed_at           TEXT,
  UNIQUE (tenant_id, code)
);

CREATE TABLE IF NOT EXISTS action_plans (
  id           TEXT PRIMARY KEY,
  tenant_id    TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  finding_id   TEXT NOT NULL REFERENCES audit_findings(id) ON DELETE CASCADE,
  action       TEXT NOT NULL,
  responsible  TEXT NOT NULL,
  due_date     TEXT NOT NULL,
  status       TEXT NOT NULL DEFAULT 'nao_iniciado',
  progress     INTEGER NOT NULL DEFAULT 0,
  created_by   TEXT NOT NULL,
  created_at   TEXT NOT NULL,
  completed_at TEXT
);

CREATE TABLE IF NOT EXISTS follow_ups (
  id              TEXT PRIMARY KEY,
  tenant_id       TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  finding_id      TEXT NOT NULL REFERENCES audit_findings(id) ON DELETE CASCADE,
  action_plan_id  TEXT REFERENCES action_plans(id) ON DELETE CASCADE,
  follow_date     TEXT NOT NULL,
  status          TEXT NOT NULL,
  effectiveness   TEXT,
  notes           TEXT,
  verified_by     TEXT NOT NULL,
  created_at      TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS control_tests (
  id                  TEXT PRIMARY KEY,
  tenant_id           TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  internal_control_id TEXT NOT NULL REFERENCES internal_controls(id) ON DELETE CASCADE,
  program_id          TEXT REFERENCES audit_programs(id) ON DELETE SET NULL,
  test_type           TEXT NOT NULL,
  sample_size         INTEGER NOT NULL,
  sample_tested       INTEGER NOT NULL,
  deviations          INTEGER NOT NULL DEFAULT 0,
  result              TEXT NOT NULL,
  performed_by        TEXT NOT NULL,
  performed_at        TEXT NOT NULL,
  notes               TEXT
);

CREATE TABLE IF NOT EXISTS assets (
  id          TEXT PRIMARY KEY,
  tenant_id   TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  name        TEXT NOT NULL,
  asset_type  TEXT NOT NULL,
  criticality TEXT NOT NULL,
  owner       TEXT,
  created_at  TEXT NOT NULL,
  UNIQUE (tenant_id, name)
);

CREATE TABLE IF NOT EXISTS risks (
  id                      TEXT PRIMARY KEY,
  tenant_id               TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  code                    TEXT NOT NULL,
  title                   TEXT NOT NULL,
  asset                   TEXT,
  process                 TEXT,
  threat                  TEXT NOT NULL,
  vulnerability           TEXT NOT NULL,
  likelihood              INTEGER NOT NULL,
  impact                  INTEGER NOT NULL,
  inherent_score          INTEGER NOT NULL,
  inherent_band           TEXT NOT NULL,
  treatment               TEXT,
  treatment_justification TEXT,
  owner                   TEXT NOT NULL,
  accepted_until          TEXT,
  residual_likelihood     INTEGER,
  residual_impact         INTEGER,
  residual_score          INTEGER,
  residual_band           TEXT,
  status                  TEXT NOT NULL DEFAULT 'aberto',
  created_by              TEXT NOT NULL,
  created_at              TEXT NOT NULL,
  updated_at              TEXT NOT NULL,
  UNIQUE (tenant_id, code)
);

CREATE TABLE IF NOT EXISTS risk_appetite (
  tenant_id         TEXT PRIMARY KEY REFERENCES tenants(id) ON DELETE CASCADE,
  low_max           INTEGER NOT NULL,
  medium_max        INTEGER NOT NULL,
  high_max          INTEGER NOT NULL,
  max_accepted_band TEXT NOT NULL DEFAULT 'medio',
  updated_by        TEXT,
  updated_at        TEXT
);

CREATE TABLE IF NOT EXISTS risk_controls (
  risk_id             TEXT NOT NULL REFERENCES risks(id) ON DELETE CASCADE,
  internal_control_id TEXT NOT NULL REFERENCES internal_controls(id) ON DELETE CASCADE,
  PRIMARY KEY (risk_id, internal_control_id)
);

CREATE TABLE IF NOT EXISTS risk_findings (
  risk_id    TEXT NOT NULL REFERENCES risks(id) ON DELETE CASCADE,
  finding_id TEXT NOT NULL REFERENCES audit_findings(id) ON DELETE CASCADE,
  PRIMARY KEY (risk_id, finding_id)
);

CREATE TABLE IF NOT EXISTS risk_assets (
  risk_id  TEXT NOT NULL REFERENCES risks(id) ON DELETE CASCADE,
  asset_id TEXT NOT NULL REFERENCES assets(id) ON DELETE CASCADE,
  PRIMARY KEY (risk_id, asset_id)
);

CREATE TABLE IF NOT EXISTS policies (
  id                      TEXT PRIMARY KEY,
  tenant_id               TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  code                    TEXT NOT NULL,
  title                   TEXT NOT NULL,
  version                 TEXT NOT NULL,
  owner                   TEXT NOT NULL,
  content                 TEXT,
  content_hash            TEXT NOT NULL,
  review_frequency_months INTEGER NOT NULL,
  last_review             TEXT,
  next_review             TEXT,
  status                  TEXT NOT NULL DEFAULT 'ativa',
  created_at              TEXT NOT NULL,
  updated_at              TEXT NOT NULL,
  UNIQUE (tenant_id, code)
);

CREATE TABLE IF NOT EXISTS policy_acceptances (
  id          TEXT PRIMARY KEY,
  tenant_id   TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  policy_id   TEXT NOT NULL REFERENCES policies(id) ON DELETE CASCADE,
  employee    TEXT NOT NULL,
  accepted_at TEXT NOT NULL,
  method      TEXT,
  UNIQUE (policy_id, employee)
);

CREATE TABLE IF NOT EXISTS compliance_exceptions (
  id                  TEXT PRIMARY KEY,
  tenant_id           TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  code                TEXT NOT NULL,
  internal_control_id TEXT,
  framework_id        TEXT,
  catalog_code        TEXT,
  justification       TEXT NOT NULL,
  approver            TEXT NOT NULL,
  approved_at         TEXT NOT NULL,
  expires_at          TEXT NOT NULL,
  status              TEXT NOT NULL DEFAULT 'ativa',
  finding_id          TEXT,
  created_by          TEXT NOT NULL,
  created_at          TEXT NOT NULL,
  UNIQUE (tenant_id, code)
);

CREATE TABLE IF NOT EXISTS kris (
  id             TEXT PRIMARY KEY,
  tenant_id      TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  code           TEXT NOT NULL,
  name           TEXT NOT NULL,
  framework_id   TEXT,
  metric         TEXT NOT NULL,
  unit           TEXT DEFAULT '%',
  direction      TEXT NOT NULL DEFAULT 'maior_melhor',
  target         REAL,
  warn_threshold REAL,
  crit_threshold REAL,
  current_value  REAL,
  measured_at    TEXT,
  status         TEXT NOT NULL DEFAULT 'sem_dados',
  owner          TEXT,
  UNIQUE (tenant_id, code)
);

CREATE TABLE IF NOT EXISTS compliance_snapshots (
  id           TEXT PRIMARY KEY,
  tenant_id    TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  period       TEXT NOT NULL,
  payload      TEXT NOT NULL,
  payload_hash TEXT NOT NULL,
  created_at   TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS siem_events (
  id           TEXT PRIMARY KEY,
  tenant_id    TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  source       TEXT NOT NULL,
  external_ref TEXT NOT NULL,
  title        TEXT NOT NULL,
  severity     TEXT NOT NULL,
  payload      TEXT,
  received_at  TEXT NOT NULL,
  finding_id   TEXT,
  UNIQUE (tenant_id, source, external_ref)
);

CREATE TABLE IF NOT EXISTS audit_log (
  seq        INTEGER PRIMARY KEY AUTOINCREMENT,
  tenant_id  TEXT NOT NULL,
  actor      TEXT NOT NULL,
  actor_role TEXT NOT NULL,
  action     TEXT NOT NULL,
  entity     TEXT NOT NULL,
  entity_id  TEXT NOT NULL,
  payload    TEXT NOT NULL,
  prev_hash  TEXT NOT NULL,
  entry_hash TEXT NOT NULL,
  created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS ix_audit_log_tenant ON audit_log(tenant_id, seq);