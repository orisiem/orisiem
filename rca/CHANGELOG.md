# Changelog

Formato baseado em Keep a Changelog. Versionamento semântico.

## [1.0.0] — 2026-12-27

### Adicionado
- Pacote de Análise de Causa Raiz Automática (RCA) do ORI SIEM, implementação original em Python stdlib.
- Linha do tempo correlacionada por janela temporal e pivôs (usuário, ativo, IP, processo), com coesão temporal.
- Grafo de entidades e raio de impacto (blast radius) por BFS limitado em saltos.
- Sete templates de hipótese de causa raiz com pontuação ponderada, evidências e lacunas.
- Playbooks PB-01 a PB-07 e sugestão de próximas verificações.
- Portão de aprovação humana (ActionGate) com execução dry-run por padrão.
- Trilha de auditoria encadeada por hash SHA-256 com verificação de integridade.
- API HTTP stdlib e painel do console com grafo em SVG, sem CDN e sem rede externa.
- Testes unittest e caso sintético de demonstração.
- Documentação técnica completa (ORI-SIEM-RCA-Documentacao.docx e docs/RCA.md).

## [Não lançado]
- Inferência causal, fingerprint de sequência e blast radius preditivo (roadmap).
