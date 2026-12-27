# Regras de detecção

## Formato YAML

Uma regra por documento. Várias regras no mesmo arquivo são separadas por `---`.

```yaml
id: auth-falha-001            # obrigatório e único
    title: Falha de autenticação   # obrigatório
    level: medium                  # info | low | medium | high | critical
    description: texto curto
    logsource: {category: authentication}
    detection:
      selection:
        event.action: logon
        event.outcome: failure
      filter_servico:
        user.name|endswith: "$"
      condition: selection and not filter_servico
    tags: [attack.credential_access, attack.t1110]
    falsepositives: [Senha expirada]
    alert: true                    # opcional; high/critical já alertam
    enabled: true                  # padrão
```

## Seleção

- Um mapa é **AND** entre campos.
- Uma lista de mapas é **OR** entre mapas.
- O campo pode ter **um** modificador: `campo|operador`.

## Operadores

| Operador | Semântica | Exemplo |
|---|---|---|
| `eq` (padrão) | Igualdade; texto sem caixa | `event.action: logon` |
| `neq` | Negação de igualdade | `event.outcome\|neq: success` |
| `contains` | Substring; lista = OR | `process.command_line\|contains: ["-enc", "-e "]` |
| `startswith` / `endswith` | Prefixo/sufixo | `user.name\|endswith: "$"` |
| `in` | Valor atual pertence à lista | `destination.port\|in: [22, 3389]` |
| `gt` `gte` `lt` `lte` | Comparação numérica | `severity_id\|gte: 4` |
| `exists` | Campo presente/ausente | `user.name\|exists: true` |
| `cidr` | IP dentro da rede | `source.ip\|cidr: 10.0.0.0/8` |
| `re` | Regex (case-insensitive) | `process.command_line\|re: '\bnc(at)?\s'` |
| `glob` | Curinga `*` e `?` | `host.name\|glob: srv-*` |

### Semântica de lista

- **Lista no valor atual** (o campo do evento é uma lista): **OR** entre os itens,
  em qualquer operador — inclusive `in`.
- **Lista no valor esperado**: **OR** entre as opções, exceto em `in`, onde a lista
  é o conjunto de opções procurado no valor atual.

Exemplo: `destination.port|in: [22, 3389]` casa quando o evento traz `22`, `"22"`,
`3389` ou `"3389"`. Já um evento com `destination.port: ["22", "3389"]` também
casa, porque a lista no valor atual é combinada com OR.

Operador desconhecido ou regex inválida levanta `RuleError`.

## Condição

```
condition: selection and not filter_servico
condition: 1 of sel_*
condition: all of them
condition: (sel_a or sel_b) and not sel_c
```

Gramática: `or` < `and` < `not` < átomo. `N of padrão` aceita glob ou `them`.
Limite de 512 tokens. Sem `eval`.

## Correlação

```yaml
id: corr-bruteforce-001
    title: Força bruta (5 falhas / 5 min)
    level: high
    correlation:
      type: event_count        # event_count | value_count | temporal_ordered
      rules: [auth-falha-001]
      group_by: [user.name, source.ip]
      timespan: 5m             # 30s, 5m, 1h, 1d ou segundos
      threshold: {gte: 5}      # ou {gt: 4}
```

| Tipo | Exige | Dispara quando |
|---|---|---|
| `event_count` | `threshold` | N acertos na janela |
| `value_count` | `field` + `threshold` | N valores distintos do campo |
| `temporal_ordered` | — | Acertos na ordem de `rules` |

Depois de disparar, a regra entra em **cooldown** de uma janela e o buffer é limpo.
A janela é mantida em ordem por timestamp (`bisect`), então evento fora de ordem
não corrompe a contagem.

## Tempo do evento

| Origem | Como é interpretado |
|---|---|
| ISO-8601 (`2026-12-26T12:00:05Z`) | Direto, em UTC |
| Epoch em segundos, ms, µs ou ns | Detectado pela magnitude |
| Syslog RFC 3164 sem ano (`Dec 25 21:00:00`) | Ano corrente; se cair no futuro, ano anterior |
| Ausente ou inválido | Hora de ingestão |

## Quando o alerta é emitido

`alert: true` **ou** `level` em `high`/`critical`. Regras de nível baixo alimentam
só a correlação.

## Como testar uma regra

1. `python -m orisiem rules rules` — valida sintaxe e ids duplicados.
2. Escreva um caso positivo e um negativo em `tests/test_core.py`.
3. Rode `python -m unittest discover -s tests -v`.

## Boas práticas

- Toda regra tem dono, versão no Git e `falsepositives` documentado.
- Regra sem fonte de dado disponível é cobertura **provisória**.
- Preferir `endswith`/`contains` a `re` — mais barato e menos surpresa.
- Nunca usar o conteúdo de log como caminho, URL ou instrução.
