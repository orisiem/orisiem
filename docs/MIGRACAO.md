# Migração v1 → v2

A v1.0.0 substitui integralmente o pacote `siem_soar`. Nada do código antigo
foi mantido: o núcleo novo tem API, CLI, testes e documentação próprias.

## Mapa de módulos

| Antes (removido) | Agora | Observação |
|---|---|---|
| `src/siem_soar/models.py` | `orisiem/models.py` | `Event` e `Alert` imutáveis; `Case` como dataclass |
| `src/siem_soar/rules.py` | `orisiem/detect/rule.py` + `operators.py` + `condition.py` | Motor dividido em três peças |
| `src/siem_soar/correlation.py` | `orisiem/detect/correlation.py` | Janela ordenada com `bisect`; `temporal_ordered` sem `threshold` |
| `src/siem_soar/engine.py` | `orisiem/detect/engine.py` | Só orquestra detecção e correlação |
| `src/siem_soar/ingest.py` | `orisiem/ingest.py` | `parse_record` devolve `Parsed` |
| `src/siem_soar/connectors.py` | `orisiem/soar.py` | `ActionRegistry` como allowlist |
| `src/siem_soar/playbooks.py` | `orisiem/soar.py` | `Playbook`, `Step`, `Runner` |
| `src/siem_soar/cti.py` | `orisiem/indicators.py` | Indicador com TLP e validade |
| `src/siem_soar/tenancy.py` | `orisiem/tenancy.py` | RBAC com `Principal` |
| `src/ori_api_cli/` | `orisiem/api.py` + `cli.py` | API e CLI no mesmo pacote |
| `src/ori_cti_connectors/` | — | Fora do núcleo (conectores de feed) |
| `src/ori_vuln_feeds/` | `orisiem/risk.py` (exposição) | Carga de feeds fica para o próximo módulo |
| `src/siem_soar_mvp.py` | — | Monolito descartado |
| `backend/mvp.py` | `orisiem/cli.py` (`demo`) | Demonstração pela CLI |
| `regras/*.yml` | `rules/*.yml` | Formato preservado; regra `temporal_ordered` sem threshold |
| `playbooks/*.yml` | — | Playbooks reescritos no formato de `docs/SOAR.md` |

## O que foi removido do repositório

- `src/siem_soar/`, `src/ori_api_cli/`, `src/ori_cti_connectors/`,
  `src/ori_vuln_feeds/`, `src/siem_soar_mvp.py`
- `backend/`, `regras/`, `playbooks/`, `scripts/`, `tests/` antigos
- `install.sh`, `requirements.txt`, `.gitlab-ci.yml`
- Documentação que descrevia a arquitetura anterior

## O que foi mantido

`frontend/dashboard/`, `automations/n8n/`, `infra/`, `exemplos/`, `examples/`
 e `.github/`.

## Como portar uma regra antiga

| Antes | Agora |
|---|---|
| `event.action: logon` | igual |
| `user.name\|endswith: "$"` | igual |
| `condition: selection and not filter` | igual |
| `correlation.threshold` ausente em `event_count` | passa a ser obrigatório |
| `temporal_ordered` com `threshold` | remover o `threshold` |
| `alert: true` só em `high`/`critical` | continua; `alert: true` força em qualquer nível |

## Como portar um playbook

| Antes | Agora |
|---|---|
| `action: firewall.block_ip` | registrado em `ActionRegistry` |
| `requires_approval: true` | igual, e pausa com `paused_approval` |
| token no YAML | `token_env` com nome da variável de ambiente |

## Verificação

```bash
python -m orisiem rules rules
python -m unittest discover -s tests -v
python -m orisiem demo
```
