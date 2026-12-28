<!-- docs/CHANGELOG.md -->
# Changelog

## 1.0.0 — 27/12/2026
- Primeira entrega do módulo ORI DFIR como pacote único e delimitado.
- Casos forenses por tenant com quatro papéis e auditoria encadeada append-only.
- Evidências com SHA-256 na coleta, reverificação, cadeia de custódia append-only encadeada, cópias de trabalho marcadas e legal hold.
- Planos de aquisição para disco, memória, rede, nuvem e logs com checklist.
- Parsers originais: syslog/texto, CSV/TSV/JSON estruturado, bodyfile (MACB).
- Super-timeline com normalização UTC e fuso original preservado, deduplicação e filtros.
- Extração de IOCs com proveniência e exportação `ori.cti.indicator.v1`.
- Achados com citação obrigatória e revisão com segregação de funções.
- Relatório HTML com hash de conteúdo e fluxo de aprovação humana antes da emissão.
- CLI completa, testes automatizados e documentação (arquitetura, decisões, configuração, uso, testes, limitações).