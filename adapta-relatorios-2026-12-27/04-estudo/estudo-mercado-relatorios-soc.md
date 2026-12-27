# Estudo de mercado — relatórios de SOC/SIEM (referência de boas práticas)

## O que os melhores relatórios têm em comum
- Período comparativo (MoM/WoW) com delta.
- Sumário executivo em 3 linhas e KPIs no topo.
- Série temporal sempre que há métrica.
- Top-N e ranking.
- Aging e backlog.
- Drill-down para evidência.
- Distribuição por severidade.
- Seção de ações e recomendações com prazo.
- Apêndice metodológico com definições.
- White-label por tenant.
- Agendamento e exportação.
- Controle de acesso por papel.

## O que o ORI adotou de original
- Métricas canônicas ORI: MTTD, MTTA, MTTR, MTTC e MTTP.
- Cobertura MITRE ATT&CK como métrica de primeira classe.
- Custo por incidente acoplado ao FinOps.
- Economia de horas do SOAR como KPI.
- Isolamento multi-tenant nativo com tenant_id obrigatório e RBAC por relatório.
- Report builder que reutiliza os widgets dos dashboards.
- Relatório de tenant white-label.
- Política de licença aberta com atribuição preservada.
- Cadeia de custódia no DFIR.
- Dataset sintético determinístico por tenant para validação.

## O que NÃO foi copiado
Layouts, textos, queries e marcas de fornecedores. Apenas conceitos públicos de boas práticas são referenciados: Splunk Enterprise Security, Elastic Security, Microsoft Sentinel, Google Chronicle/SecOps, CrowdStrike Falcon, IBM QRadar, Wazuh.

## Limitações e próximos passos
- Os dados são sintéticos e não refletem operação real.
- Os widgets de tabela e série usam dados de exemplo.
- Próximos passos: integração com fontes reais, validação com analistas e ajuste de métricas por cliente.
