# ORI SIEM — Índice da documentação

Versão 1.0.7 · núcleo `orisiem` · Python 3.11+

| Documento | O que responde |
|---|---|
| [Arquitetura](ARQUITETURA.md) | Como as camadas se conectam, fronteiras de confiança e decisões de projeto |
| [Modelo de dados](MODELO-DE-DADOS.md) | `Event`, `Alert`, `Case`, campos canônicos, deduplicação e retenção |
| [Regras de detecção](REGRAS.md) | Sintaxe YAML, operadores, condição, correlação e como escrever/testar regra |
| [SOAR](SOAR.md) | Playbooks, ações permitidas, aprovação humana e render de template |
| [Execuções persistentes](EXECUCOES.md) | Retomar `paused_approval` entre execuções com SQLite |
| [Feeds e vulnerabilidades](FEEDS.md) | Parsers KEV/EPSS/NVD/OSV/MISP/STIX e priorização por exposição |
| [Backends de eventos](BACKENDS.md) | Protocolo `EventBackend` e backend OpenSearch |
| [API](API.md) | Endpoints, autenticação, RBAC, exemplos e códigos de erro |
| [Segurança](SEGURANCA.md) | Modelo de ameaça, controles, auditoria, segredos e isolamento |
| [Operação](OPERACAO.md) | Instalação, execução, testes, backup, métricas e roadmap |
| [Migração v1 → v2](MIGRACAO.md) | Mapa do código antigo para o novo e o que foi removido |

## Mapa do código

| Módulo | Responsabilidade | Depende de |
|---|---|---|
| `orisiem/models.py` | `Event`, `Alert`, `Case`, tempo e `flatten` | stdlib |
| `orisiem/errors.py` | Exceções tipadas do núcleo | stdlib |
| `orisiem/ingest.py` | Parsers JSON, syslog, CEF, chave=valor, texto | models, errors |
| `orisiem/normalize.py` | Aliases → schema canônico | stdlib |
| `orisiem/detect/operators.py` | Operadores de campo (allowlist) | errors |
| `orisiem/detect/condition.py` | Condição booleana sem `eval` | errors |
| `orisiem/detect/rule.py` | Modelo de regra e carregador YAML | operators, condition, models |
| `orisiem/detect/correlation.py` | Janelas temporais e cooldown | rule, models |
| `orisiem/detect/engine.py` | Orquestra detecção + correlação | rule, correlation |
| `orisiem/risk.py` | Score de incidente e de exposição | stdlib |
| `orisiem/dedup.py` | Chave de deduplicação | stdlib |
| `orisiem/indicators.py` | Indicadores CTI com TLP e validade | models |
| `orisiem/feeds.py` | Parsers KEV, EPSS, NVD, OSV, MISP, STIX | indicators, errors |
| `orisiem/vulns.py` | `VulnStore` e priorização de CVEs | feeds, risk |
| `orisiem/net.py` | Validação de destino público e download HTTPS | errors |
| `orisiem/backends.py` | `EventBackend`, `OpenSearchBackend`, `BackedStore` | store, net, errors |
| `orisiem/store.py` | Casos + auditoria em SQLite; janelas por tenant | models |
| `orisiem/tenancy.py` | RBAC e chaves de API | errors |
| `orisiem/soar.py` | Playbooks, ações, retries e render seguro | models, errors |
| `orisiem/executions.py` | `ExecutionStore` e `PersistentRunner` (retomada) | soar, store, models |
| `orisiem/actions.py` | Ações SOAR padrão com dry-run | soar, net, errors |
| `orisiem/ratelimit.py` | Limitador de taxa em memória | stdlib |
| `orisiem/pipeline.py` | Fluxo completo | todos acima |
| `orisiem/api.py` | HTTP (extra `api`) | pipeline, store, tenancy, ratelimit |
| `orisiem/cli.py` | `demo`, `rules`, `ingest` | pipeline, detect |

## Fluxo em uma frase

Registro bruto → `parse_record` → `normalize` → `Event` → `Engine.process` →
`Alert` → CTI → `incident_score` → dedup → `Store` → caso.

## Convenções do repositório

- Uma dependência externa: `PyYAML`. O resto é biblioteca padrão.
- Sem `eval`, `exec`, `pickle` ou `subprocess` no núcleo.
- Docstrings em todos os módulos, classes e funções públicas.
- Nomes de código em português quando são de domínio (regra, alerta, caso).
- Regras YAML em `rules/`, uma família por arquivo.
- Playbooks YAML em `playbooks/`.
