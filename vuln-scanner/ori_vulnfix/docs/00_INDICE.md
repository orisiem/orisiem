# 00 — Índice da documentação — ORI VULN REMEDIATION

Versão: 1.0.0 — 2026-12-27
Pacote: `ori_vulnfix` (componente ORI VULN REMEDIATION do ORI SIEM)

## Documentos

| # | Documento | Conteúdo |
|---|---|---|
| 01 | [01_ESTUDO_REMEDIACAO.md](01_ESTUDO_REMEDIACAO.md) | Estudo de remediação assistida, conceitos públicos, tabela comparativa, princípios e mapa de módulos |
| 02 | [02_ARQUITETURA.md](02_ARQUITETURA.md) | Visão geral, diagrama, módulos, fluxo de dados, máquinas de estado, persistência, multi-tenant, integração |
| 03 | [03_DECISOES.md](03_DECISOES.md) | 15 ADRs (contexto, decisão, alternativas rejeitadas, consequências) |
| 04 | [04_CONFIGURACAO.md](04_CONFIGURACAO.md) | `config.example.json` campo a campo, janelas, canário, aprovação, credenciais, caminhos, catálogo, inteligência, SLA |
| 05 | [05_USO.md](05_USO.md) | Guia operacional: fluxo feliz, mitigação, falha/rollback, fora de janela, governança, erros comuns, rotina |
| 06 | [06_TESTES.md](06_TESTES.md) | Comando de execução, 96 testes por arquivo, errata, alvos simulados, o que não é testado, como ampliar |
| 07 | [07_LIMITACOES.md](07_LIMITACOES.md) | Limitações honestas da versão 1.0.0 |

## Outros arquivos do pacote

| Arquivo | Conteúdo |
|---|---|
| [../README.md](../README.md) | Instalação, fluxo rápido, princípios, mapa de módulos |
| [../CHANGELOG.md](../CHANGELOG.md) | Histórico consolidado das 6 partes |
| [../VERSION](../VERSION) | Versão 1.0.0 |
| [../config.example.json](../config.example.json) | Referência de configuração |
| `../data/fixdb/fixes.json` | Catálogo de correções de **exemplo** |
| `../data/fixdb/intel.example.json` | Inteligência de **exemplo** |

## Leitura sugerida

1. Novo no projeto: 01 → 02 → 05.
2. Operação diária: 05 (seções 1 a 5) e 04.
3. Revisão técnica: 03 → 06 → 07.
4. Auditoria/conformidade: 02 (seções 7 a 9) e 05 (seção 5).