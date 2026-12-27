# Execuções persistentes de playbooks

O `Runner` de `orisiem.soar` executa o playbook de uma vez. Quando um passo
exige aprovação (`requires_approval: true`), a execução para em
`paused_approval` — e esse estado **se perde** se o processo reiniciar.

O `PersistentRunner` resolve isso gravando o estado em SQLite.

## Uso

```python
from orisiem.actions import default_registry
from orisiem.executions import ExecutionStore, PersistentRunner
from orisiem.soar import load_playbooks

playbook = load_playbooks(["playbooks"])[0]
store = ExecutionStore("execucoes.sqlite")
runner = PersistentRunner(default_registry(dry_run=True), store, tenant_id="t1")

execucao = runner.start(playbook, alert)          # para em paused_approval
execucao = runner.approve(playbook, execucao["id"], "bloquear")   # retoma
```

## O que é gravado

| Campo | Conteúdo |
|---|---|
| `id` | UUID da execução |
| `tenant_id` | Tenant dono da execução |
| `playbook_id`, `alert_id` | Origem da execução |
| `status` | `running`, `paused_approval`, `ok`, `error` |
| `current_step` | Índice do próximo passo a rodar |
| `context` | `{"alert": {...}}` para re-renderizar `{{ ... }}` na retomada |
| `trail` | Lista de `{step, status, result|error, attempts}` |
| `approved` | Lista de ids de passos aprovados |

## Fluxo

```mermaid
flowchart LR
    A["start(playbook, alert)"] --> B["create execution"]
    B --> C["roda passos"]
    C -->|"requires_approval"| D["paused_approval"]
    D --> E["approve(execution_id, step_id)"]
    E --> C
    C -->|"fim"| F["ok"]
    C -->|"erro com stop"| G["error"]
```

## Regras

- `approve` exige que o passo exista no playbook (`ConnectorError` se não).
- `approve` sobre execução de outro tenant (ou inexistente) → `ConnectorError`.
- A aprovação é por **passo** e fica gravada: reprocessar não pede de novo.
- `retries` e `on_error` funcionam igual ao `Runner` síncrono.
- O `trail` é preservado entre retomadas; a trilha final mostra a história
  completa, incluindo o `awaiting_approval`.

## Segurança

- Mesmo isolamento por `tenant_id` do `Store` (a consulta filtra por tenant).
- O `context` guarda apenas o dicionário do alerta; nenhum segredo vai para o
  banco.
- SQLite com `WAL` quando o arquivo é persistente.

## Limites conhecidos

- Uma execução = um processo (não há lock distribuído); para múltiplas
  instâncias, usar fila/lock externo.
- Sem expiração automática de execução pausada; o operador decide descartar.

## Testes

```bash
python -m unittest tests.test_executions -v
```
