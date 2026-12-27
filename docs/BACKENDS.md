# Backends de eventos

O núcleo guarda eventos em memória, em janela por tenant (`max_events`).
Para retenção maior, um backend externo implementa o protocolo
`EventBackend` e o `BackedStore` delega a ele apenas os eventos — casos,
alertas e auditoria continuam no `Store` (SQLite + memória).

## Protocolo

```python
class EventBackend(Protocol):
    def add_event(self, event: Event) -> None: ...
    def events(self, tenant_id: str, limit: int = 100) -> list[dict]: ...
```

O formato devolvido por `events` é o mesmo do `Store`:

```python
{"id": str, "timestamp": str (ISO), "source": str, "fields": dict}
```

## Backends disponíveis

| Backend | Transporte | Quando usar |
|---|---|---|
| `OpenSearchBackend` | REST JSON | busca full-text, agregação, investigação |
| `ClickHouseBackend` | HTTP/JSON | alto volume, correlação histórica, agregação por coluna |

Ambos usam só a biblioteca padrão (`urllib`).

## OpenSearch

```python
from orisiem.backends import BackedStore, OpenSearchBackend

backend = OpenSearchBackend(
    "https://os.exemplo.invalid",   # HTTPS público por padrão
    index_prefix="ori-events",
    allow_private=False,            # True só para cluster local
    resolve_dns=True,               # resolve o host e recusa IP interno
)
store = BackedStore(path="ori.sqlite", backend=backend)
```

| Operação | Requisição |
|---|---|
| `add_event` | `POST {url}/{prefix}-{tenant}/_doc` com documento JSON |
| `events` | `POST {url}/{prefix}-{tenant}/_search` com `size`, `sort` por `@timestamp` desc e `term` em `tenant_id` |

O índice do tenant é sanitizado (só minúsculas, dígitos, `-` e `_`).

## ClickHouse

```python
from orisiem.backends import BackedStore, ClickHouseBackend

backend = ClickHouseBackend(
    "https://ch.exemplo.invalid",
    table="ori_events",             # identificador validado
    allow_private=False,
    resolve_dns=True,
    user_env="ORI_CH_USER",         # nome da variável de ambiente
    key_env="ORI_CH_PASSWORD",      # nome da variável de ambiente
)
store = BackedStore(path="ori.sqlite", backend=backend)
```

| Operação | Requisição |
|---|---|
| `add_event` | `POST {url}/?query=INSERT INTO {tabela} FORMAT JSONEachRow` com a linha JSON |
| `events` | `POST {url}/?query=SELECT ... WHERE tenant_id = {tenant:String} ORDER BY ts DESC LIMIT n FORMAT JSONEachRow&param_tenant=...` |

- O **tenant vai como parâmetro** (`param_tenant`), não interpolado no SQL.
- O **nome da tabela** é validado como identificador (`^[A-Za-z_][A-Za-z0-9_]*$`).
- O `LIMIT` é convertido para `int`.
- Credenciais opcionais: `X-ClickHouse-User` / `X-ClickHouse-Key` lidos de
  variáveis de ambiente nomeadas em `user_env` e `key_env` (padrão
  `ORI_CH_USER` / `ORI_CH_PASSWORD`). O parâmetro recebe o **nome** da variável,
  nunca o valor.
- `fields` é gravado como String de JSON e desserializado na leitura.

## Segurança (vale para os dois)

- Por padrão a URL precisa ser **HTTPS pública**: mesma validação anti-SSRF
  do restante do núcleo (`check_public_https`).
- O host pode ser **IP literal** (recusado se interno/loopback) ou **nome**
  (resolvido por DNS; recusado se algum endereço resolvido for interno).
- `allow_private=True` aceita `http://` e host interno, para cluster local.
  Use só quando a URL for configuração confiável do operador.
- `resolve_dns=False` pula a resolução DNS (testes offline).
- Redirecionamento não é seguido (`NoRedirect`).
- Falha de transporte ou resposta inválida viram `ConnectorError`.

## Testes

```bash
python -m unittest tests.test_backends tests.test_clickhouse -v
```

Os testes injetam um transporte falso e usam `resolve_dns=False`:
nenhuma conexão de rede é aberta.
