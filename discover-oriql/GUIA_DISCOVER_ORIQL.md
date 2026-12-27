
# Guia rápido — Discover e ORIQL

## Como abrir o Discover

Execute `python ori_siem/ori_server.py` e acesse http://localhost:8080. Escolha o intervalo de tempo, o tenant e escreva a consulta. Pressione Ctrl+Enter para executar.

## Anatomia da consulta

Uma consulta ORIQL tem uma busca (filtros e texto livre) seguida, opcionalmente, de estágios separados por `|`.

```
event_type = auth AND outcome = failure | stats count() by user | sort -count
```

## Operadores

| Operador | Uso |
|---|---|
| `=` | Igual, sem diferenciar maiúsculas; aceita `*` e `?` |
| `==` | Igual, diferenciando maiúsculas |
| `!=` | Diferente (exige o campo existir) |
| `> >= < <=` | Comparação numérica ou temporal |
| `contains`, `startswith`, `endswith` | Texto |
| `in (...)` | Pertence à lista |
| `~` / `!~` | Expressão regular |
| `exists` / `is null` | Presença ou ausência |

## Semântica de nulos

- Comparadores são falsos quando o campo não existe.
- `NOT campo = x` inclui os eventos sem o campo.
- `campo exists` exige valor não vazio.

## Estágios de pipe

`where`, `stats`, `timechart`, `top`, `sort`, `head`, `fields`, `rename`, `eval`, `dedup`.

## Funções de agregação

`count`, `dc`, `sum`, `avg`, `min`, `max`, `p50`, `p90`, `p95`, `p99`, `values`, `first`, `last`.

## Exemplos comentados

```
# 1. Logons falhos
event_type = auth AND outcome = failure

# 2. Logons falhos por usuário
event_type = auth AND outcome = failure | stats count() by user

# 3. Top 10 IPs de origem
* | top 10 src_ip

# 4. Série temporal por severidade
* | timechart span=1h count by severity

# 5. Erros 5xx por URL
http_status >= 500 | stats count() by url | sort -count

# 6. Texto livre e campo
"failed password" AND host = web-*

# 7. Usuários distintos por host
event_type = auth | stats dc(user) by host

# 8. Percentis de bytes
event_type = http | stats p50(bytes), p95(bytes), p99(bytes)

# 9. Comandos suspeitos
process_cmdline contains "whoami" | fields @timestamp, host, user, process_cmdline

# 10. Eventos sem usuário
NOT user exists

# 11. Normalizar e somar
event_type = network | eval proto = lower(protocol) | stats sum(bytes) by proto

# 12. Origens únicas bloqueadas
action = deny | dedup src_ip | head 20

# 13. Destinos bloqueados em portas críticas
action = deny AND dst_port in (22, 3389) | top 5 dst_ip

# 14. Primeiro e último evento por usuário
event_type = auth | stats first(@timestamp), last(@timestamp) by user
```

## Pergunta do analista → consulta

| Pergunta | Consulta |
|---|---|
| Quem mais errou a senha? | `event_type = auth AND outcome = failure \| top 10 user` |
| De onde vêm os bloqueios? | `action = deny \| top 10 src_ip` |
| Os erros estão crescendo? | `http_status >= 500 \| timechart span=1h count` |
| Hosts com mais logons? | `event_type = auth \| stats count() by host \| sort -count` |
| PowerShell suspeito? | `process_name = powershell.exe AND process_cmdline contains "-enc"` |
| Usuários no bastion? | `host = bastion-* \| stats dc(user)` |

## Boas práticas

- Informe sempre a janela de tempo.
- Use aliases legíveis com `as`.
- Evite curinga à esquerda (`*valor`) em alto volume.
- Prefira filtros de campo antes de texto livre.

## Desempenho

Filtre por tenant e tempo primeiro; depois por campo; agregue por último.
