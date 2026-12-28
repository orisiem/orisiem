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

O agrupamento é **organizacional**: a mesma pessoa pode executar todas as tarefas, sem restrição por disciplina (decisão do dono, 2026-12-27). A segurança fica nas salvaguardas operacionais, definidas em `DISCIPLINE_SECURITY` (registry) e travadas por testes:

- **Ação destrutiva pede confirmação explícita e fica auditada**; automação nasce em dry-run.
- **Menor privilégio técnico por serviço:** a coleta só escreve eventos brutos; a interface só lê (escrita apenas pelos serviços donos dos dados, via API autenticada).
- **Privilégio de sistema é só da Plataforma.**
- **Integridade:** evidências e trilhas com hash; CTI com proveniência e TLP; correção de vulnerabilidade com snapshot e reteste.
- **Isolamento de tenants** testado adversarialmente em todas as disciplinas.
- Segregação de funções **entre pessoas** existe como política opcional para clientes enterprise (desligada por padrão).

## Menu do console

O menu do console segue o fluxo de trabalho do analista (padrão dos SIEMs líderes): **Visão geral → Operação e Resposta → Investigação e Hunting → Detecção e Inteligência → Dados e Ativos → Administração**, com busca global, seletor de tempo global e atalhos de teclado — prático e dinâmico para executar qualquer tarefa sem trocar de papel.
