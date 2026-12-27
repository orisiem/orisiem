# Regras e playbooks

## Regras de detecção

Regras são YAML originais em `regras/`, inspiradas em conceitos públicos de
detecção, sem copiar regras proprietárias. Estrutura conceitual:

```yaml
id: AUTH-001
title: Falhas repetidas de autenticação
severity: high
logsource: {product: ssh}
detection:
  selection:
    event.action: authentication
    event.outcome: failure
  condition: selection
correlation:
  type: event_count
  group_by: [source.ip, user.name]
  timespan: 5m
  threshold: 5
mitre: [T1110]
```

Consulte os arquivos em `regras/` para a sintaxe exata aceita pela versão
atual. Seleções suportam igualdade e modificadores documentados no código de
`rules.py`; a condição booleana é interpretada por parser próprio, sem `eval`.
Regra inválida deve falhar no carregamento/teste, nunca silenciosamente em
produção.

Correlações cobrem contagem em janela, valores distintos e sequência temporal
ordenada. Toda regra nova precisa de evento positivo, evento negativo,
fronteira de janela/limiar e teste de deduplicação.

## Playbooks SOAR

Playbooks são YAML em `playbooks/` e descrevem gatilho, passos, ação,
parâmetros, condição, aprovação e rollback:

```yaml
id: pb-auth-001
name: Resposta a força bruta
trigger: {rule_ids: [corr-bruteforce-001], min_severity: high}
steps:
  - id: enriquecer
    action: enrich.ip
    params: {ip: "{{ alert.context.source.ip }}"}
  - id: bloquear
    action: firewall.block_ip
    requires_approval: true
    on_error: stop          # stop | continue
    retries: 0              # 0..5
    params: {ip: "{{ alert.context.source.ip }}", minutes: 60}
    rollback:
      action: firewall.unblock_ip
      params: {ip: "{{ alert.context.source.ip }}"}
```

Modelo de segurança (fail-closed, testado em
`tests/test_soar_seguranca_aprovacao.py`):

- **Aprovação forçada:** ação destrutiva (`firewall.block_ip`,
  `host.isolate`, `iam.disable_user`, `email.quarantine` etc., ou
  conector com `destructive = True`) exige aprovação humana mesmo se
  o YAML omitir ou zerar `requires_approval`. Sem aprovação o passo
  pausa em `awaiting_approval` e os seguintes não executam.
- **Aprovação vinculada e de uso único:** prefira o objeto
  `Approval(playbook, passo, alerta, aprovador, validade)`; na CLI,
  `--aprovar passo`, `--aprovar playbook/passo` ou
  `--aprovar playbook/passo/alerta`, sempre com `--aprovador`. Uma
  aprovação libera um passo de um alerta só — não o lote inteiro.
- **Dry-run total é o padrão:** nada grava arquivo, bloqueia IP,
  isola host ou envia webhook; a simulação valida a configuração
  (URL/token_env/TTL/alvo) para o erro aparecer antes da execução.
  Conector simulado sem integração real (EDR/IAM/e-mail) falha
  fechado fora do dry-run, sem fingir fila.
- **Validação estrita:** `requires_approval: "false"`, `on_error`
  com typo, retries absurdo, id de passo duplicado ou playbook sem
  `id` recusam o carregamento inteiro.
- **Idempotência e rollback:** retomar após aprovação não repete
  passo concluído (ticket não duplica); falha com `on_error: stop`
  desfaz os passos concluídos em ordem inversa (spec `rollback` ou
  `connector.rollback`); `executor.rollback_execution(...)` reverte
  execução concluída. Blocklist tem TTL com expiração aplicada
  (`prune_expired`) e desbloqueio como rollback.
- **Auditoria:** cada execução tem id, horários, tenant/ambiente e,
  por passo, status, duração, params sanitizados (segredo redigido),
  escopo/aprovador da aprovação e modo dry-run. Conector recebe só o
  resumo mínimo do alerta; campo extra só via template explícito.
- **Conectores:** webhook só HTTPS público, sem credencial na URL,
  sem redirect, `token_env` em padrão permitido e fail-closed;
  blocklist recusa IP interno/especial e motivo não injeta linha;
  arquivo JSONL fica contido no diretório base e redige segredos.

## Checklist de contribuição

- ID estável, título claro, severidade e MITRE quando aplicável.
- Fixture sintética positiva/negativa e teste automatizado.
- Sem IP/domínio/hash real, segredo ou dado pessoal.
- Impacto, falso positivo provável e ação recomendada documentados.
- Playbook destrutivo com aprovação, dry-run, idempotência e rollback.
