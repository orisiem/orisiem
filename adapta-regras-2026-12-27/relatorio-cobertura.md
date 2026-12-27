# Relatório de cobertura — ORI SIEM Pacote de Regras v1.0.0

## Resumo

- Total de regras: **54**
- Fontes: **9** (mais MITRE ATT&CK como taxonomia de referência)
- Severidades: critical 4, high 25, medium 23, low 2
- Técnicas MITRE distintas: **40**
- Status de todas as regras: **disabled**

## Tipos de origem

- **Regra aberta importada**: regra original em licença aberta, copiada com atribuição e licença preservadas.
- **Equivalente original**: regra reescrita pela equipe ORI a partir do conceito publicado, sem copiar o texto original.
- **Referência**: apenas o conceito e o mapeamento MITRE são registrados; nenhuma lógica de detecção é incluída.

## Cobertura por fonte

| Fonte | Licença de referência | Modo | Nº regras | Link |
|---|---|---|---|---|
| SigmaHQ | DRL-1.1 | equivalente original | 6 | https://github.com/SigmaHQ/sigma |
| Elastic Detection Rules | Elastic License 2.0 | equivalente original | 6 | https://github.com/elastic/detection-rules |
| Splunk Security Content | Apache-2.0 | equivalente original | 6 | https://github.com/splunk/security_content |
| Microsoft Sentinel | MIT | equivalente original | 6 | https://github.com/Azure/Azure-Sentinel |
| Google Chronicle / YARA-L | proprietário | referência | 6 | https://detections.org/sources/ |
| CrowdStrike Falcon | proprietário | referência | 6 | https://detections.org/sources/ |
| Palo Alto Cortex XSIAM | proprietário | referência | 6 | https://detections.org/sources/ |
| Fortinet FortiSIEM | proprietário | referência | 6 | https://detections.org/sources/ |
| Wazuh | GPLv2 | referência | 6 | https://detections.org/sources/ |

## O que ficou de fora e por quê

- **Elastic (ELv2)**: source-available, não OSI. Uso restrito; as regras entram apenas como equivalentes originais.
- **CrowdStrike Falcon, Palo Alto Cortex XSIAM, Fortinet FortiSIEM**: proprietários. Somente referência de conceito.
- **Google Chronicle / YARA-L**: sem licença aberta verificável. Somente referência.
- **Wazuh (GPLv2)**: copyleft. Conceitos mapeados, sem cópia de código de regra.
- **MITRE ATT&CK**: usado apenas como taxonomia; não contém regras.

## Modelo canônico ORI

Campos de cada regra, nesta ordem: `id`, `title`, `description`, `status`, `severity`, `logsource` {product, service}, `detection` {…, condition}, `mitre` {tactics, techniques}, `tags`, `source` {vendor, origin, reference_license, reference_url}, `author`, `license`, `references`, `falsepositives`.

## Como importar o catálogo original

- **SigmaHQ (DRL-1.1)**: manter author, link e licença ao redistribuir.
- **Splunk Security Content (Apache-2.0)**: manter NOTICE e atribuição.
- **Microsoft Sentinel (MIT)**: manter aviso de copyright e licença.
- **Elastic (ELv2)**: uso interno apenas; não redistribuir como serviço.

## Como habilitar as regras

1. Importe o arquivo `ori-rules-bundle.yaml` ou os arquivos por fonte.
2. Revise cada regra e o campo `falsepositives`.
3. Habilite manualmente alterando `status` de `disabled` para `enabled`.

Nenhuma regra é habilitada automaticamente.
