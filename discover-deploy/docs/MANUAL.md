# docs/MANUAL.md — configuração, CLI e operação

## Configuração (JSON)
Chaves aceitas em `DiscoveryConfig` (chaves desconhecidas são erro): `tenant_id`,
`allowed_networks`, `excluded_networks`, `ports`, `rate{hosts_per_second,
connections_per_second, timeout_s, banner_timeout_s, dns_timeout_s}`, `max_hosts`,
`max_ports_per_host`, `inventory_path`, `audit_path`, `installer_dir`, `known_hosts`,
`dry_run`, `discovery_source`.

## Configuração por ambiente
`ORI_DISCOVER_ALLOWED_NETWORKS` (obrigatória, CSV de CIDRs), `ORI_DISCOVER_EXCLUDED_NETWORKS`,
`ORI_DISCOVER_TENANT_ID`, `ORI_DISCOVER_PORTS`, `ORI_DISCOVER_MAX_HOSTS`,
`ORI_DISCOVER_MAX_PORTS_PER_HOST`, `ORI_DISCOVER_INVENTORY_PATH`, `ORI_DISCOVER_AUDIT_PATH`,
`ORI_DISCOVER_INSTALLER_DIR`, `ORI_DISCOVER_KNOWN_HOSTS`, `ORI_DISCOVER_DRY_RUN`,
`ORI_DISCOVER_HOSTS_PER_SECOND`, `ORI_DISCOVER_CONN_PER_SECOND`, `ORI_DISCOVER_TIMEOUT_S`,
`ORI_DISCOVER_BANNER_TIMEOUT_S`, `ORI_DISCOVER_DNS_TIMEOUT_S`.

## Credenciais (referências, nunca valores no plano)
| Referência | Uso |
|---|---|
| `ORI_AGENT_DEPLOY_SSH` + `_KEY_PATH` (arquivo) + `_ACCOUNT` | instalação por SSH |
| `ORI_AGENT_DEPLOY_WINRM` (valor) | helper WinRM lê do ambiente |
| `ORI_AGENT_DEPLOY_NETWORK` (valor) | coleta agentless |
| `ORI_AGENT_INSTALLER_HMAC_KEY` | verificação do manifesto assinado |
| `ORI_DISCOVER_ALLOW_REAL_APPLY=1` | libera execução real |

## Comandos