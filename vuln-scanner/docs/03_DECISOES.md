<!-- packages/ori_vulnscan/docs/03_DECISOES.md -->
# 03 — Decisoes de projeto (ADRs resumidos)

- **ADR-01 — Sem dependencias externas.** SQLite, socket, ssl, hashlib, json,
  csv. Instalacao leve em qualquer servidor e auditavel por inteiro.
- **ADR-02 — Parser X.509 proprio.** Ler certificado sem `cryptography`,
  para manter a regra do ADR-01. Cobre CN, issuer, validade, assinatura,
  chave e SAN, que e o necessario para os checks.
- **ADR-03 — Checks por especificacao publica.** Cada faixa de versao tem uma
  CVE publicada e um link de referencia. Nenhuma regra proprietaria.
- **ADR-04 — Impressao digital por CVE.** Quando ha CVE, a identidade do
  achado e `host|porta|CVE`; achado sem CVE usa `host|porta|check_id`. Evita
  duplicidade entre familias e da estabilidade ao re-teste.
- **ADR-05 — Nada destrutivo.** Nao existe check destrutivo no registro. O
  motor verifica o registro antes de varrer e bloqueia com auditoria se algum
  aparecer (defesa em profundidade).
- **ADR-06 — Credencial so por referencia.** `env:NOME` ou `file:/caminho`;
  arquivo precisa de `chmod 600`. Segredo nunca vai para o banco nem para o
  relatorio.
- **ADR-07 — Autorizacao explicita.** Alvo sem `authorized=true` e
  `authorization_ref` e recusado; rede fora de `authorized_networks` e recusada.
- **ADR-08 — Priorizacao explicavel.** KEV vale 35, SSVC ate 25, EPSS ate 20,
  CVSS ate 20, exposicao ate 10, criticidade ate 8; score limitado a 100 e
  faixas P0 (75+), P1 (50+), P2 (25+), P3.
- **ADR-09 — Base de inteligencia local.** Feeds sao importados para JSON e
  carregados no inicio; cambemada fecha a planejada, funciona off-line.
- **ADR-10 — Testes sem rede.** Todo acesso passa por `Transport`; os testes
  usam `FakeTransport` e certificado DER sintetico.