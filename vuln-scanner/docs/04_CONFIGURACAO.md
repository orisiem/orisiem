<!-- packages/ori_vulnscan/docs/04_CONFIGURACAO.md -->
# 04 — Configuracao

## Banco

`--db caminho.db` (padrao `ori_vulnscan.db`). Um banco por instalacao; o
isolamento entre clientes e por `tenant_id` dentro do banco.

## Politica (`Policy`)

| Campo | Significado | Padrao |
|---|---|---|
| `authorized_networks` | faixas CIDR autorizadas | vazio (obrigatorio) |
| `exclusions` | CIDR, host ou host:porta | vazio |
| `ports` | portas a sondar | `DEFAULT_PORTS` (32 portas) |
| `scan_window` | `{weekdays:[0-6], start:"HH:MM", end:"HH:MM", tz:"-03:00"}` | sem janela |
| `intensity.max_hosts` | limite de hosts expandidos | 64 |
| `intensity.port_rate` | conexoes por segundo | 100 |
| `intensity.burst` | rajada do token bucket | 20 |
| `intensity.timeout_s` | timeout por probe | 1.5 |
| `credentialed` | habilita checks autenticados | false |
| `credential_ref` | `env:NOME` ou `file:/caminho` | nenhum |
| `allow_http_probe` | permite HEAD HTTP | true |
| `allow_tls_probe` | permite handshake TLS | true |
| `allow_snmp_probe` | permite GET SNMP community public | false |

## Base de inteligencia

`data/intel/` contem `nvd.json`, `kev.json` e `epss.json`. Para atualizar:

    python3 -m ori_vulnscan intel-load \
        --nvd nvdcve-2.0.json --kev known_exploited_vulnerabilities.json \
        --epss epss_scores.csv --dir data/intel

Os arquivos entregues no repositorio sao **snapshots de exemplo**; em producao
carregue os feeds oficiais (NVD 2.0, CISA KEV, EPSS).