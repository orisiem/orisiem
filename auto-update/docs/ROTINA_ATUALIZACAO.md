# ORI SIEM · Rotina Automática de Atualização

Documento normativo da rotina que mantém sistema operacional, SIEM, agentes e
inteligência sempre atualizados com governança, rollback e auditoria.

## 1. Objetivo

Manter a plataforma ORI SIEM em versão suportada e as bases de inteligência
atualizadas, sem intervenção manual não registrada, com risco controlado:
dry-run por padrão, aprovação humana para ações de impacto, rollback automático
em falha e trilha de auditoria completa.

## 2. Escopo (5 domínios)

| Domínio | Script | Janela padrão | Frequency |
|---|---|---|---|
| Sistema (Linux/Ubuntu) | `ori-update-system.py` | 02:00–04:00 diário | diária |
| SIEM (ORI) | `ori-update-siem.py` | 03:00–05:00 domingo | semanal |
| Agentes | `ori-update-agents.py` | 03:00–05:00 quarta | semanal |
| Inteligência | `ori-update-intel.py` | 05:00–06:00 diário | diária |
| APTs | `ori-update-apts.py` | 05:00–06:00 terça | semanal |

Fora do escopo: mudança de arquitetura, migração de banco planejada, alteração
de inventário e instalação de novos produtos.

## 3. Arquitetura
