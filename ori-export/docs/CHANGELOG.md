# Changelog — ORI EXPORT

## [1.0.0] — 2026-12-27
### Adicionado
- Motor de exportação com `csv`, `json`, `jsonl`, `txt`, `html` (impressão/PDF),
  `svg`, `png` (encoder próprio + fonte 5×7) e `xlsx` (zip + XML), tudo em stdlib.
- Perfis por contexto: `search`, `dashboard`, `widget`, `alerts`, `cases`, `audit`,
  `assets`, `report`, com colunas, formatos e formato padrão.
- Governança: tenant obrigatório, papel mínimo por contexto, formato por contexto,
  projeção estrita de colunas, mascaramento LGPD por padrão, teto duro de linhas.
- Exportação assíncrona: `JobStore`, `AsyncRunner`, status, token de download, expiração.
- Proveniência versionada `ori.export/1` com assinatura SHA-256, embutida em todos os formatos.
- Auditoria de toda exportação (Memory, JSONL append-only e SQLite) incluindo download.
- Especificação de botões/menus por tela (`console.py`) e snippet `app.js`.
- Testes automatizados (`unittest`) de formatos e governança com dados sintéticos.
- Documentação completa: estudo, arquitetura, ADRs, configuração, uso, console,
  testes e limitações.