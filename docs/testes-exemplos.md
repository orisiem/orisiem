# Testes, exemplos e benchmarks

## Executar

```bash
python3 -m unittest discover -s tests -v
node --check frontend/dashboard/app.js
python3 scripts/generate_docs_index.py --check
```

## Mapa da suíte

| Arquivo | Cobertura principal |
|---|---|
| `tests/test_siem_soar.py` | normalização, correlação, playbook e ponta a ponta |
| `tests/test_motor_agente2.py` | regras, correlação/SOAR e conectores |
| `tests/test_ingest_universal.py` | formatos, fluxos misturados, schema, timestamps e quarentena |
| `tests/test_cti.py` | IOC local, dedupe, confiança, expiração e match |
| `tests/test_cti_connectors.py` | parsers CTI, TTL, agregação e transporte sem chave |
| `tests/test_vuln_feeds.py` | CVSS, parsers, fusão e score de vulnerabilidade |
| `tests/test_api_cli.py` | fachada API e CLI de IOC/alerta/score/feeds |
| `tests/test_qa_core_quality.py` | fronteiras do núcleo, regras, correlação, SOAR e CTI |
| `tests/test_qa_api_integration_quality.py` | erros, limites e integração API/CLI |
| `tests/test_qa_security_static_quality.py` | chamadas perigosas, sinks, SSRF/path/template e XXE |
| `tests/test_mvp.py` | MVP executável legado/demonstração |
| `tests/test_tenancy_iam.py` | isolamento multi-tenant, RBAC+ABAC, break-glass e auditoria |
| `tests/test_installer.py` | instalador Ubuntu: dry-run, idempotência e hardening |
| `tests/test_n8n_workflows.py` | workflows n8n importáveis, sem credenciais embutidas |

Estado verificado em 25/12/2026 (Python 3.12.3): **286 testes executados,
suíte `OK`, 22 expected failures**. Comandos e resultados completos no
[runbook operacional](runbook-operacional.md#9-comandos-testados-nesta-revisão).

Expected failures representam comportamento conhecido ainda em evolução; não
devem ser removidos sem implementar e provar o comportamento. Teste novo deve
usar IPs de documentação (RFC 5737), domínios `.invalid`, hashes/CVEs
fictícios e relógio fixo quando houver expiração/janela.

## Exemplos

- `exemplos/eventos.jsonl` e `exemplos/syslog.log` — fluxo básico.
- `exemplos/formatos/` — logs misturados, CSV/TSV e CloudTrail sintéticos.
- `exemplos/iocs.json`, `iocs.csv`, `iocs-stix.json` — IOC local.
- `examples/events.jsonl` — exemplo complementar.

## Benchmarks

`scripts/bench_ingest_quality.py` mede ingestão/normalização e qualidade;
`scripts/bench_correlation_quality.py` mede correlação, CTI, score e engine.
Benchmark é diagnóstico local com dados sintéticos, não promessa de capacidade
de produção. Registre máquina, versão, tamanho da massa e comando ao comparar.
