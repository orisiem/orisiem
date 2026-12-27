# SPEC — ORI Report Builder v1.0.0

## Objetivo
Permitir criar, validar, renderizar e exportar relatórios de SOC/SIEM por tenant, reutilizando os widgets dos dashboards.

## Arquitetura em camadas
1. Modelo de dados (relatório, seções, widgets).
2. Contrato de dados (valores literais ou fonte "series.alertas").
3. Renderização DOM/SVG sem dependências.
4. Exportação (HTML, CSV, JSON, PDF via impressão).
5. Agendamento e armazenamento local por tenant.

## Modelo de dados do relatório
- id, nome, tenant_id, versao, periodicidade, cabecalho, rbac, agendamentos, secoes[widgets].

## Catálogo de widgets
kpi, linha, barra, pizza, tabela, texto, sla.

## RBAC e matriz de permissões
| Papel | visualizar | criar | editar | excluir | agendar | publicar |
|---|---|---|---|---|---|---|
| viewer | sim | não | não | não | não | não |
| analyst | sim | sim | sim | não | sim | não |
| admin | sim | sim | sim | sim | sim | sim |

## Isolamento multi-tenant
Todo relatório exige tenant_id. Operações de leitura e escrita validam o tenant.

## Agendamento
Tipos diário, semanal (diasSemana) e mensal (diaMes), com hora e formatos de exportação.

## Formatos de exportação
HTML standalone, CSV, JSON e PDF via window.print().

## Trilha de auditoria
Cada alteração deve registrar usuário, data e versão.

## Limites e erros
- ORI E1: tenant_id ausente.
- ORI E2: tenant divergente.
