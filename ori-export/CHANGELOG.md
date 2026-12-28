# Changelog — ORI EXPORT

## [1.0.1] — 2026-12-27
### Corrigido
- `profiles.py`: ampliação de `profile.formats` nos contextos tabulares para alinhar
  perfis, estudo e testes — `search` (+ svg, png), `alerts` (+ txt, svg, png),
  `cases` (+ txt, svg, png), `assets` (+ txt, svg, png), `report` (+ svg).
  `audit` permanece sem imagens (png/svg continuam negados por política).
  Corrige os erros `unsupported_format_for_context` em `assets/txt`, `assets/png`
  e `search/svg`.
- `masking.py`: nova regra `username` (aplicada a `user`, `user_name`, `src_user`,
  `usuario`, `login`, `account`, `upn`, `principal`). Quando o valor tem formato
  UPN/e-mail, o domínio é preservado (`usuario0@corp.local` → `u***@c***.local`);
  sem `@`, aplica máscara parcial (`u***`). Corrige a falha
  `test_mascaramento_aplicado_por_padrao` (antes a coluna `user` caía em
  `identity` e perdia o domínio).
### Alterado
- Versão do pacote para `1.0.1` (`VERSION`, `version.py`, `pyproject.toml`).
- `docs/CONSOLE.md`: tabela de formatos por tela atualizada e nota de política
  da auditoria.
### Testes
- Nenhum teste alterado. Suíte executada: 25 testes (21 já passavam; 3 erros e
  1 falha corrigidos pela mudança de perfis e de mascaramento).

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