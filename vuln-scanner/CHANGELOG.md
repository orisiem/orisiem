<!-- packages/ori_vulnscan/CHANGELOG.md -->
# Changelog — ORI VULN SCANNER

Formato baseado em Keep a Changelog. Datas em AAAA-MM-DD.

## [1.0.0] — 2026-12-27
### Adicionado
- Pacote Python stdlib `ori_vulnscan` completo (sem dependencias externas).
- Gestao de alvos e politicas por tenant com autorizacao formal obrigatoria.
- Motor de varredura seguro com rate limit, janela e auditoria encadeada.
- Descoberta de servicos por TCP connect, banner, HTTP HEAD e TLS (parser X.509 proprio).
- 19 checks originais: TLS/certificado, versao vulneravel, fim de vida, configuracao e exposicao.
- Cruzamento com NVD/CVE, CISA KEV e EPSS em base local, com importadores dos feeds oficiais.
- Priorizacao KEV > SSVC > EPSS + CVSS + exposicao + criticidade do ativo.
- Ciclo de vida do achado com SLA por severidade e re-teste automatico de regressao.
- Relatorios JSON, CSV e Markdown com resumo executivo e top riscos.
- CLI completa, 7 modulos de teste (unittest, sem rede) e documentacao versionada.

### Seguranca
- Nenhum check destrutivo no registro; o motor bloqueia e audita qualquer um que apareca.
- Segredo de credencial representado apenas por referencia; nunca persistido no banco.
- Trilha de auditoria com hash SHA-256 encadeado e verificacao de integridade.