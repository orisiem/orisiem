# Arquitetura — ORI EXPORT 1.0.0

## 1. Camadas
1. **Borda/console** (`console.py`): especificação de botões/menus por tela + snippet `app.js`.
2. **Serviço** (`service.py`): orquestra autorização → projeção → mascaramento →
   proveniência → renderização → auditoria → (sync | async).
3. **Governança** (`governance.py`, `config.py`, `masking.py`): tenant, papel, formato,
   teto de linhas, teto duro, mascaramento LGPD.
4. **Proveniência** (`provenance.py`): objeto versionado `ori.export/1` com assinatura SHA-256.
5. **Formatos** (`formats/`): `csv`, `json`, `jsonl`, `txt`, `html` (impressão/PDF),
   `svg`, `png` (encoder próprio), `xlsx` (zip + XML).
6. **Auditoria** (`audit.py`): sinks em memória, JSONL append-only e SQLite.
7. **Assíncrono** (`jobs.py`): `JobStore`, `AsyncRunner` (thread), status e token.

## 2. Fluxo de uma exportação
`ExportRequest` → `get_profile` → `authorize` → `check_tenant` → `check_row_budget` →
projeção de colunas do perfil → `mask_rows` → `provenance.build` →
`render` (sync)  ou  `jobs.submit` (async) → `audit.record` → `ExportResult`.
Grande em bytes: o artefato síncrono é promovido a job já concluído.

## 3. Diagrama (texto)