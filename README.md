# ORI SIEM

**Vigie. Decida. Responda. Prove.**

Núcleo SIEM + SOAR open source em Python 3.11+, seguro por padrão: ingestão
universal, normalização canônica, detecção por regras YAML, correlação
temporal, scoring de risco auditável, casos com SLA, trilha de auditoria
encadeada por hash, SOAR com aprovação humana e execução persistente,
priorização de vulnerabilidades e backend de eventos externo.

> Estado: **v1.0.7 — núcleo funcional**. Não é produto de produção.

## Por que existe

Ferramentas tradicionais são caras, complexas, presas a fornecedor ou difíceis
de operar. O ORI SIEM nasce com outra proposta:

- **Operação primeiro:** fila priorizada, contexto em um clique, ações com aprovação.
- **Vendor-agnostic:** logs de qualquer fonte, normalizados automaticamente.
- **CTI e vulnerabilidades no caso:** IOC, KEV, EPSS, CVSS e criticidade juntos.
- **SOAR seguro:** dry-run por padrão, aprovação humana, auditoria, retomada.
- **Soberania:** auto-hospedável, código aberto, exportação sem pedir licença.
- **Brasil no centro:** pt-BR, LGPD, ISO 27001 e realidade de PMEs/MSSPs.

## Instalação rápida

```bash
python -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"          # núcleo + testes
pip install -e ".[api]"          # opcional: FastAPI

python -m orisiem demo           # pipeline com eventos sintéticos
python -m orisiem rules rules    # valida as regras YAML
python -m unittest discover -s tests -v
```

## Estrutura do pacote

```text
orisiem/
  models.py        Event, Alert, Case e utilitários de tempo
  errors.py        exceções tipadas
  ingest.py        parsers JSON, syslog, CEF, chave=valor, texto
  normalize.py     aliases -> schema canônico
  detect/
    operators.py   operadores de campo (allowlist)
    condition.py   condição booleana sem eval
    rule.py        modelo de regra + carregador YAML
    correlation.py janelas temporais
    engine.py      orquestração da detecção
  risk.py          scoring 0-100 (incidente e exposição)
  dedup.py         chave de deduplicação
  indicators.py    CTI com TLP e validade
  feeds.py         parsers KEV, EPSS, NVD, OSV, MISP, STIX
  vulns.py         VulnStore e priorização de CVEs
  net.py           validação de destino público e download HTTPS
  backends.py      EventBackend, OpenSearchBackend, BackedStore
  store.py         casos + auditoria SQLite; janelas por tenant
  tenancy.py       RBAC por chave de API
  soar.py          playbooks, ações, retries e render seguro
  executions.py    ExecutionStore e PersistentRunner (retomada)
  actions.py       ações SOAR padrão com dry-run
  ratelimit.py     limitador de taxa em memória
  pipeline.py      fluxo completo
  api.py           FastAPI (extra)
  cli.py           linha de comando
rules/             regras YAML de detecção
playbooks/         playbooks SOAR YAML
```

## Documentação

- [Índice](docs/INDICE.md)
- [Arquitetura](docs/ARQUITETURA.md)
- [Modelo de dados](docs/MODELO-DE-DADOS.md)
- [Regras de detecção](docs/REGRAS.md)
- [SOAR](docs/SOAR.md)
- [Execuções persistentes](docs/EXECUCOES.md)
- [Feeds e vulnerabilidades](docs/FEEDS.md)
- [Backends de eventos](docs/BACKENDS.md)
- [API](docs/API.md)
- [Segurança](docs/SEGURANCA.md)
- [Operação](docs/OPERACAO.md)
- [Migração v1 → v2](docs/MIGRACAO.md)

## Segurança

- Nunca envie segredos, tokens, senhas, CPF ou dados reais em issues, logs ou fixtures.
- Use apenas IPs de documentação, domínios `.invalid` e CVEs fictícios em exemplos.
- Ações destrutivas nascem em dry-run e exigem aprovação humana.
- Feeds externos só devem ser usados conforme licença e termos da fonte.
- Vulnerabilidades do próprio ORI SIEM seguem [SECURITY.md](SECURITY.md), sem divulgação pública antes da correção.

## Licença

Distribuído sob [Apache-2.0](LICENSE). O código é original. Conceitos públicos de
SIEM, SOAR, CTI, MITRE ATT&CK, ECS e OCSF podem inspirar interoperabilidade, mas
código, regras, textos e ativos proprietários de terceiros não devem ser copiados
para este repositório.

## Aviso

O ORI SIEM é uma ferramenta de apoio à operação de segurança. Não substitui
análise humana, governança, resposta a incidentes, validação jurídica ou
controles compensatórios. Decisões de bloqueio, isolamento, reset de credencial e
outras ações de impacto devem ser aprovadas por responsáveis autorizados.
