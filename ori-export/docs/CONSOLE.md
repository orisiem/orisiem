# Console — botões e menus de exportação

Versão do documento: 1.0.1 · Data: 2026-12-27 · Produto: ORI SIEM · Pacote: ORI EXPORT

Especificação gerada por `ori_export.console.spec()` (fonte única: `profiles.PROFILES`).

| Tela | Onde o botão fica | Menu |
|---|---|---|
| Busca / Discover | toolbar direita dos resultados | CSV, JSON, JSONL, XLSX, HTML/PDF, TXT, SVG, PNG |
| Dashboard | cabeçalho do painel (ao lado do período) | XLSX, CSV, JSON, HTML/PDF, PNG, SVG |
| Widget | menu ⋮ do widget | PNG, SVG, CSV, JSON, XLSX |
| Fila de alertas | toolbar da fila (ao lado dos filtros) | CSV, JSON, JSONL, XLSX, HTML/PDF, TXT, SVG, PNG |
| Casos | cabeçalho do caso | HTML/PDF, CSV, JSON, XLSX, TXT, SVG, PNG |
| Auditoria | toolbar da trilha (papel auditor) | JSONL, JSON, CSV, XLSX, HTML/PDF |
| Inventário de ativos | toolbar do inventário | CSV, JSON, XLSX, HTML/PDF, TXT, SVG, PNG |
| Relatórios | cabeçalho do relatório | HTML/PDF, XLSX, JSON, CSV, PNG, SVG |

Notas de política:
- **Auditoria não exporta imagem** (PNG/SVG negados por `governance.authorize`); é a única
  tela com restrição de formato além do padrão.
- O formato padrão de cada tela vem marcado com ★ no menu.
- Contrato de API: ver docstring de `ori_export/console.py`.