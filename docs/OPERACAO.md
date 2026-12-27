# Operação

## Requisitos

- Python 3.11, 3.12 ou 3.13
- `PyYAML` (única dependência do núcleo)
- FastAPI/uvicorn opcionais para a API

## Instalação

```bash
python -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"
pip install -e ".[api]"   # opcional
```

## Comandos

| Comando | O que faz |
|---|---|
| `python -m orisiem demo` | Roda o pipeline com 3 eventos sintéticos e imprime resumo |
| `python -m orisiem rules rules` | Valida regras YAML do diretório |
| `python -m orisiem ingest arquivo.jsonl --tenant t1` | Ingere arquivo e mostra resumo |
| `python -m unittest discover -s tests -v` | Suíte de testes |
| `orisiem ...` | Mesmo comando, via entry point instalado |

## Estrutura de conteúdo

| Diretório | Conteúdo |
|---|---|
| `rules/` | Regras YAML de detecção e correlação |
| `playbooks/` | Playbooks SOAR YAML |
| `tests/` | Testes offline |
| `docs/` | Documentação |

## Testes

| Arquivo | Cobre |
|---|---|
| `tests/test_core.py` | Parsers, operadores, condição, regras, correlação, risco, dedup, store, tenancy, CTI, SOAR (aprovação, render aninhado, retries, playbook) |
| `tests/test_actions.py` | Ações SOAR padrão (dry-run, SSRF, blocklist, confinamento) e rate limit |
| `tests/test_feeds.py` | Parsers KEV/EPSS/NVD/OSV/MISP/STIX, validação de rede, `VulnStore` |
| `tests/test_api.py` | Healthz, chave inválida, ingest + isolamento, viewer sem permissão, rate limit 429 |

A suíte da API é pulada automaticamente quando o extra `api` ou `httpx2` não
estão instalados.

## API com rate limit

```python
from orisiem.api import create_app
app = create_app(pipeline, store, principals, rate_limit_per_minute=600)
```

`0` (padrão) desliga. Resposta `429` quando a chave excede o limite na janela de
60 segundos.

## CI

`.github/workflows/ci.yml` roda em `push` e `pull_request` para `main`:

| Job | Etapas |
|---|---|
| `testes` | Matriz 3.11/3.12/3.13, `compileall`, `orisiem rules`, `unittest`, `httpx2` best-effort |
| `qualidade` | ruff, bandit, cobertura (fase 1, não bloqueante) |
| `dashboard` | `node --check` e varredura de CDN/rede externa |

## Backup e retenção

- Casos e auditoria: arquivo SQLite (`Store("ori.sqlite")`), com WAL ligado.
- Backup: copiar o arquivo com o processo parado, ou `sqlite3 .backup`.
- Eventos e alertas são voláteis (memória) — janela por tenant com `max_events`
  e `max_alerts`; retenção longa exige adaptador externo.

## Métricas recomendadas

| Categoria | Métrica |
|---|---|
| Ingestão | recebidos, parseados, quarentena, latência p95 |
| Detecção | alertas por regra, taxa de falso positivo |
| Resposta | MTTA, MTTR, SLA cumprido |
| Qualidade | regra que nunca dispara, regra que dispara sempre |

## Roadmap

| Fase | Entrega |
|---|---|
| Feito | Parsers de feed e `VulnStore` (KEV, EPSS, NVD, OSV, MISP, STIX) |
| Curto prazo | Persistência de eventos em OpenSearch/ClickHouse |
| Médio prazo | Executor persistente de playbooks |
| Médio prazo | UI conectada à API (o dashboard atual é estático) |
| Longo prazo | Multi-tenant dedicado, OIDC/SAML, exportação de evidência |

## Troubleshooting

| Sintoma | Causa provável | Ação |
|---|---|---|
| `RuleError: detection.condition ausente` | Regra sem condição | Adicionar `condition` |
| `RuleError: id de regra duplicado` | Mesmo `id` em dois arquivos | Renomear |
| `RuleError: operador desconhecido` | Modificador fora da allowlist | Ver `docs/REGRAS.md` |
| `ConnectorError: acao nao permitida` | Ação fora do `ActionRegistry` | Registrar em `default_registry` |
| `ParseError: KEV: JSON invalido` | Feed corrompido ou pagina de erro | Rever o download e a URL |
| `RuntimeError: instale o extra 'api'` | FastAPI ausente | `pip install -e ".[api]"` |
| API devolve 401 | Chave fora de `ORI_API_KEYS` | Conferir a spec |
| API devolve 429 | Rate limit atingido | Aumentar `rate_limit_per_minute` ou esperar a janela |
