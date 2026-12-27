# SOAR

## Playbook

Exemplo real em [`playbooks/resposta-bruteforce.yml`](../playbooks/resposta-bruteforce.yml):

```yaml
id: pb-resposta-bruteforce
title: Resposta a forca bruta de autenticacao
trigger:
  rule_ids: [corr-bruteforce-001]
  min_severity: high
steps:
  - id: enriquecer
    action: enrich.ip
    params: {ip: "{{ alert.context.source.ip }}"}
    on_error: continue
  - id: notificar
    action: notify.webhook
    params:
      url: "https://exemplo.invalid/hook"
      text: "{{ alert.title }} ({{ alert.context.source.ip }})"
  - id: bloquear
    action: firewall.block_ip
    requires_approval: true
    params: {ip: "{{ alert.context.source.ip }}", minutes: 60}
```

Carregamento: `load_playbooks(["playbooks"])`.

## Regras de execução

| Regra | Comportamento |
|---|---|
| Ação precisa estar registrada | Nome fora da allowlist → `ConnectorError` |
| `requires_approval: true` | Execução pausa com `status="paused_approval"` até o passo constar em `approved_steps` |
| `retries: N` | Repete a ação até N vezes após `ConnectorError`; a trilha guarda `attempts` |
| `on_error: stop` (padrão) | Erro no passo interrompe o playbook |
| `on_error: continue` | Erro é registrado na trilha e o fluxo segue |
| Dry-run | `default_registry(dry_run=True)` é o padrão |
| Render | `{{ caminho }}` lê apenas chaves de dados; funciona em strings, dicts e listas (aninhado) |

## Ações do registro padrão

`orisiem.actions.default_registry(dry_run=True, base_dir="saida-soar")`:

| Ação | Efeito | Em dry-run |
|---|---|---|
| `notify.webhook` | POST JSON; exige HTTPS, host público, sem redirect | Retorna `would_post_to` |
| `notify.file` | Grava JSONL no diretório base | Igual (é local) |
| `ticket.create` | Grava ticket em JSONL | Igual |
| `case.add_note` | Grava nota em JSONL | Igual |
| `firewall.block_ip` | Grava linha de blocklist com TTL | Retorna `would_block` |
| `host.isolate` | Simulação; aguarda conector EDR | `dry_run` |
| `enrich.ip` | Classifica escopo do IP (offline) | Igual |

## Fluxo

```mermaid
flowchart LR
    A["Alert"] --> B["Playbook.triggered_by"]
    B --> C["Runner.run"]
    C --> D["requires_approval?"]
    D -->|"sim, sem aprovacao"| E["paused_approval"]
    D -->|"nao"| F["render_deep params"]
    F --> G["ActionRegistry.run"]
    G -->|"ConnectorError"| H["retry ate N"]
    H --> G
    G --> I["trail"]
```

## Trilha

`Execution.trail` registra, por passo: `step`, `status` (`ok`, `error`,
`awaiting_approval`), `result` ou `error` e `attempts`. A trilha é o que permite
auditoria e reversão manual.

## Regra de ouro

Nenhuma ação de impacto (bloqueio, isolamento, reset de credencial) roda sem
aprovação explícita e registro de quem aprovou.
