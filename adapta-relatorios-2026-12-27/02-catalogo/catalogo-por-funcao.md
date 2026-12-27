# Catálogo por função

## CISO / Executivo
- Objetivo: Visão executiva de risco, custo e conformidade para decisão.
- Perfil RBAC: ciso
- Periodicidade recomendada: mensal
- Custo de geração: médio
- Retenção sugerida: 5 anos
- Relatórios: REL-EXEC-01 (mensal, investimento); REL-SLA-01 (mensal, reporte ao conselho); REL-VUL-01 (mensal, aceite de risco); REL-FINOPS-01 (mensal, investimento); REL-TENANT-01 (mensal, reporte ao conselho)
- Decisões: investimento, aceite de risco, reporte ao conselho

## SOC N1
- Objetivo: Triagem contínua e priorização da fila de alertas.
- Perfil RBAC: soc_n1
- Periodicidade recomendada: diário
- Custo de geração: baixo
- Retenção sugerida: 90 dias
- Relatórios: REL-SOC-01 (diário, triagem); REL-SOC-02 (semanal, priorização da fila); REL-SLA-01 (semanal, escalonamento)
- Decisões: triagem, priorização da fila, escalonamento

## SOC N2
- Objetivo: Investigação, tuning e contenção de incidentes.
- Perfil RBAC: soc_n2
- Periodicidade recomendada: semanal
- Custo de geração: médio
- Retenção sugerida: 1 ano
- Relatórios: REL-SOC-02 (semanal, tuning); REL-SLA-01 (semanal, contenção); REL-DFIR-01 (por caso, investigação); REL-IAM-01 (semanal, contenção)
- Decisões: investigação, tuning, contenção

## SOC N3
- Objetivo: Resposta a incidentes complexos e caça a ameaças.
- Perfil RBAC: soc_n3
- Periodicidade recomendada: por caso
- Custo de geração: alto
- Retenção sugerida: 5 anos
- Relatórios: REL-DFIR-01 (por caso, resposta a incidentes complexos); REL-CTI-01 (semanal, caça a ameaças); REL-SLA-01 (mensal, arquitetura de detecção); REL-OT-01 (mensal, arquitetura de detecção)
- Decisões: resposta a incidentes complexos, caça a ameaças, arquitetura de detecção

## NOC
- Objetivo: Disponibilidade e capacidade da infraestrutura monitorada.
- Perfil RBAC: noc
- Periodicidade recomendada: diário
- Custo de geração: baixo
- Retenção sugerida: 180 dias
- Relatórios: REL-SOC-01 (diário, disponibilidade); REL-OT-01 (mensal, capacidade); REL-CSPM-01 (semanal, escalonamento de infraestrutura); REL-SLA-01 (semanal, escalonamento de infraestrutura)
- Decisões: disponibilidade, capacidade, escalonamento de infraestrutura

## CTI
- Objetivo: Bloqueio de IOCs, priorização de ameaças e enriquecimento.
- Perfil RBAC: cti
- Periodicidade recomendada: diário/semanal
- Custo de geração: médio
- Retenção sugerida: 1 ano
- Relatórios: REL-CTI-01 (diário/semanal, bloqueio de IOCs); REL-DFIR-01 (por caso, priorização de ameaças); REL-VUL-01 (semanal, enriquecimento)
- Decisões: bloqueio de IOCs, priorização de ameaças, enriquecimento

## Vulnerabilidades
- Objetivo: Priorização de patch e campanhas de remediação.
- Perfil RBAC: vuln
- Periodicidade recomendada: semanal
- Custo de geração: médio
- Retenção sugerida: 2 anos
- Relatórios: REL-VUL-01 (semanal, priorização de patch); REL-CSPM-01 (semanal, campanha de remediação); REL-ISO-01 (mensal, aceite de risco)
- Decisões: priorização de patch, aceite de risco, campanha de remediação

## Compliance
- Objetivo: Evidência de auditoria e notificação de incidentes.
- Perfil RBAC: compliance
- Periodicidade recomendada: mensal
- Custo de geração: médio
- Retenção sugerida: 5 anos
- Relatórios: REL-LGPD-01 (mensal, evidência de auditoria); REL-ISO-01 (mensal, plano de ação); REL-IAM-01 (mensal, evidência de auditoria); REL-DFIR-01 (por caso, notificação de incidentes)
- Decisões: evidência de auditoria, notificação de incidentes, plano de ação

## Cliente final
- Objetivo: Visibilidade do serviço contratado e acompanhamento de SLA.
- Perfil RBAC: cliente_final
- Periodicidade recomendada: mensal
- Custo de geração: baixo
- Retenção sugerida: 2 anos
- Relatórios: REL-TENANT-01 (mensal, visibilidade do serviço contratado); REL-SLA-01 (mensal (resumida), acompanhamento de SLA)
- Decisões: visibilidade do serviço contratado, renovação, acompanhamento de SLA
