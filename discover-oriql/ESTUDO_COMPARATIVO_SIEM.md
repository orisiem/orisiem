
# Estudo comparativo de SIEMs — mecanismo de busca do ORI

## Objetivo

Escolher a linguagem de busca e análise do ORI SIEM (Discover, Query e Análises), comparando os mecanismos de mercado nos mesmos critérios, e documentar a decisão.

## Tabela comparativa

| Mecanismo | Sintaxe de filtro | Agregação | Pontos fortes | Pontos fracos |
|---|---|---|---|---|
| Elastic Discover + KQL/Lucene (ES\|QL) | KQL `campo: valor`; Lucene `campo:valor` | Visualizações e ES\|QL com `STATS` | Familiar, rápido em índices invertidos, grande ecossistema | Duas linguagens; KQL limitado para pipes; ES\|QL exige versão recente |
| Splunk SPL | `campo="valor"` dentro de `search` | `stats count by campo` | Pipes poderosos, grande comunidade | Licenciamento caro; curva de aprendizado; muitos comandos |
| Microsoft Sentinel KQL | `where campo == "valor"` | `summarize count() by campo` | Pipes claros, ótimo desempenho em grande volume | Preso ao ecossistema Azure |
| Google SecOps (Chronicle UDM Search / YARA-L) | `principal.ip = "x"` em UDM | Agregação em YARA-L | Modelo UDM normalizado; buscas rápidas | Dois modos com sintaxes distintas |
| Wazuh (via OpenSearch/Kibana) | KQL/Lucene do OpenSearch Dashboards | Visualizações e agregações do OpenSearch | Open source; integra ao ecossistema Elastic | Sem linguagem de pipes própria |
| IBM QRadar AQL | `WHERE campo = 'valor'` | `GROUP BY` com funções agregadas | SQL conhecido | Verboso para exploração rápida |

## Critérios de análise

1. **Facilidade para o analista** — filtros legíveis no estilo KQL dispensam SQL para a busca básica.
2. **Poder de agregação e pipes** — pipes no estilo SPL permitem encadear agregação, ordenação e renomeação.
3. **Desempenho** — a janela de tempo e o tenant são aplicados antes dos estágios de agregação.
4. **Curva de aprendizado** — uma única sintaxe, com poucos estágios, em vez de duas linguagens.

## Decisão

O ORI adota a **ORIQL**: filtro no estilo KQL combinado com pipes no estilo SPL. O analista escreve uma busca natural e, quando precisa agregar, acrescenta estágios sem trocar de linguagem. A escolha prioriza a facilidade de uso e a previsibilidade, mantendo a semântica de nulos explícita.

## Exemplos comparativos

As sintaxes de terceiros são representativas e podem variar por versão.

### (a) Logon falho por usuário

| Plataforma | Consulta |
|---|---|
| ORI | `event_type = auth AND outcome = failure \| stats count() by user` |
| Splunk | `index=auth action=failure \| stats count by user` |
| Sentinel KQL | `SigninLogs \| where ResultType != 0 \| summarize count() by UserPrincipalName` |
| Elastic KQL / ES\|QL | `event.type: auth and event.outcome: failure` / `FROM logs \| WHERE outcome == "failure" \| STATS count() BY user` |
| QRadar AQL | `SELECT username, COUNT(*) FROM events WHERE outcome = 'failure' GROUP BY username` |

### (b) Top IPs de origem

| Plataforma | Consulta |
|---|---|
| ORI | `* \| top 10 src_ip` |
| Splunk | `index=* \| top limit=10 src_ip` |
| Sentinel KQL | `CommonSecurityLog \| summarize count() by SourceIP \| top 10 by count_` |
| Elastic KQL / ES\|QL | `FROM logs \| STATS c = COUNT(*) BY src_ip \| SORT c DESC \| LIMIT 10` |
| QRadar AQL | `SELECT sourceip, COUNT(*) FROM events GROUP BY sourceip ORDER BY COUNT(*) DESC LIMIT 10` |

### (c) Série temporal por severidade

| Plataforma | Consulta |
|---|---|
| ORI | `* \| timechart span=1h count by severity` |
| Splunk | `index=* \| timechart span=1h count by severity` |
| Sentinel KQL | `Event \| summarize count() by bin(TimeGenerated, 1h), EventSeverity` |
| Elastic KQL / ES\|QL | `FROM logs \| STATS c = COUNT(*) BY bucket = BUCKET(@timestamp, 1 hour), severity` |
| QRadar AQL | `SELECT DATEFORMAT(starttime,'HH') AS h, severity, COUNT(*) FROM events GROUP BY h, severity` |

### (d) Texto livre combinado com campo

| Plataforma | Consulta |
|---|---|
| ORI | `"failed password" AND host = web-*` |
| Splunk | `"failed password" host=web-*` |
| Sentinel KQL | `Syslog \| where SyslogMessage has "failed password" and Computer startswith "web-"` |
| Elastic KQL / ES\|QL | `"failed password" and host.name: web-*` |
| QRadar AQL | `SELECT * FROM events WHERE UTF8(payload) LIKE '%failed password%' AND hostname LIKE 'web-%'` |
