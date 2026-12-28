# docs/ARQUITETURA.md

## Fluxo
1. `cli discover` carrega `DiscoveryConfig` e valida o escopo (`AuthorizationScope`).
   Rede curinga `0.0.0.0/0` e escopo vazio são rejeitados.
2. `DiscoveryEngine.run()`:
   - enumera alvos das redes autorizadas, respeitando `excluded_networks` e `max_hosts`;
   - ping sweep (ICMP, com fallback TCP connect) com `RateLimiter` de hosts;
   - por host vivo: TCP connect nas portas configuradas, banner nas portas de banner,
     DNS reverso, MAC da tabela ARP local, heurística de SO;
   - domínio de diretório: FQDN + portas de diretório → confirmação por DNS SRV;
   - grava o ativo no inventário (SQLite) e audita host, SO, serviços e domínio.
3. `DeploymentPlanner.plan()` ordena os ativos e decide o método por ativo, gerando
   `DeploymentPlan` em dry-run com `approval_token = sha256(corpo estável do plano)`.
4. `DeploymentExecutor.apply()` valida token; em `--commit` verifica o manifesto
   assinado, o digest do artefato e as credenciais por referência; monta o argv em
   lista (sem shell) e registra resultado na auditoria.
5. `inventory reconcile` compara o inventário descoberto com registros de CMDB.

## Camadas
| Módulo | Responsabilidade |
|---|---|
| `models.py` | Ativo, serviço, ids estáveis, serialização canônica |
| `config.py` | Configuração, faixas de rate limit, carga por JSON/ambiente |
| `scope.py` | Autorização de faixas, enumeração de alvos, exclusões |
| `ratelimit.py` | Limite de taxa por operação |
| `netprobe.py` | Sondas de leitura (ICMP, TCP, banner, DNS SRV, ARP) |
| `osguess.py` | Heurística de SO + confiança + evidências |
| `inventory.py` | Persistência, histórico de primeira/última vez, reconciliação |
| `engine.py` | Orquestração da descoberta e auditoria |
| `signing.py` | Manifesto assinado (HMAC-SHA256) e verificação de artefatos |
| `planner.py` | Decisão do método e plano dry-run |
| `executor.py` | Aplicação do plano com aprovação e travas |
| `audit.py` | Trilha append-only encadeada por hash |

## Modelo de dados
`Asset(asset_id, tenant_id, ip, hostname, mac, os_family, os_confidence, services[],
domain, first_seen, last_seen, evidence[], discovery_source)`.
`asset_id = "ori-" + sha256(tenant_id|ip)[:16]` — estável entre execuções.