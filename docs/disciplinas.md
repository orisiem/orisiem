# Módulos por disciplina

Decisão de 2026-12-27: os 27 módulos do ORI SIEM são administrados **por disciplina** (associação de serviços), não um a um. Cada módulo pertence a exatamente uma disciplina. A definição vive em `modulos/ori_modules/registry.py` (`DISCIPLINES`), com testes em `modulos/tests/test_disciplines.py`.

| Disciplina | Módulos |
|---|---|
| Plataforma | nucleo, integracao, observabilidade, nuvem-escala, auto-update, atualizacoes |
| Coleta e Dados | agente-ori, camadas-dados, descoberta-deploy |
| Detecção e Hunting | regras-deteccao, discover-oriql, rca, risco-entidade |
| Inteligência (CTI) | cti, cti-pro, feeds-cti |
| Vulnerabilidades | vuln-scanner, vuln-fix |
| Resposta e Automação | dfir, drp-takedown, ruleops, automacao-n8n, exportacao |
| Governança, Risco e Conformidade | grc, iam-multitenant |
| Experiência e Relatórios | console-dashboards, relatorios |

Instalação, relatórios de cobertura e o console usam a disciplina como unidade de administração; a instalação de uma disciplina resolve as dependências dos seus módulos automaticamente.

## Segurança do agrupamento (melhores práticas)

O agrupamento segue segregação de funções e menor privilégio — definido em `DISCIPLINE_SECURITY` (registry) e travado por testes:

- **Quem aprova não executa:** só a disciplina **Governança/GRC** aprova; ela não executa nada técnico (independência da auditoria).
- **Quem detecta não responde:** Detecção e Hunting é só análise/leitura; a execução é da Resposta e Automação.
- **Resposta não se autoaprova:** ação destrutiva da Resposta exige aprovação da Governança (dry-run por padrão).
- **Vulnerabilidades propõe, não aplica:** varredura e plano são da disciplina; aplicar correção é fluxo da Resposta com aprovação.
- **Privilégio de sistema é só da Plataforma** — nenhuma outra disciplina tem acesso de sistema.
- **Experiência e Relatórios é somente leitura** — nenhum caminho de escrita a partir da interface.
- **Coleta escreve bruto e não decide:** não altera detecções nem responde.
- **CTI publica com proveniência e TLP** e não executa resposta.
